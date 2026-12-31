"""Measure native unscoped and covering-/0 coexistence on signed encrypted routes."""

import argparse
import asyncio
from contextlib import ExitStack
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time

import cryptography
import dns
import dns.edns
import dns.flags
import dns.message
import dns.rdatatype
from dns.rdatatype import A, DNSKEY, RRSIG, to_text
import h2
import hpack
import hyperframe

from check_bind_ipv6_forwarding import service
from independent_dnssec import LEAF, chain, generate, verify as verify_signature
from observe_s05_cache import POOL, PROBE, overlay, sha
from policy_report_wire import record_sections
from replay_daemon_dnssec import certificates
from replay_resolver_service import ROOT, require
from replay_signed_ecs_overlap import Peer as SignedPeer
from runtime_source import capture_runtime_source, same_runtime_source
from zero_coexist_case import (ENVIRONMENT_REQUIREMENTS, INPUT, SOURCES, profiles,
                               resolve_capture_path)


SOURCE = '2001:db8::22'
LISTEN = ('127.0.0.1', 15354)
CERT_NAME = 'peer.lab.example.com'


class Peer(SignedPeer):
    def __init__(self, records, validating):
        super().__init__(records, allow_unscoped_leaf=True)
        self.validating = validating

    async def receive(self, wire, source, send_wire, transport):
        request = dns.message.from_wire(wire)
        item, = request.question
        ecs = [option for option in request.options if option.otype == dns.edns.ECS]
        require(source == SOURCE and bool(request.flags & dns.flags.RD) and
                bool(request.flags & dns.flags.CD) is self.validating and
                bool(request.ednsflags & dns.flags.DO), 'zero-cap peer source or flags differ')
        row = dict(source=source, name=item.name.to_text(), type=to_text(item.rdtype),
                   ecs=None, transport=transport, rd=True, cd=self.validating, do=True)
        self.queries.append(row)
        if item.rdtype == A:
            require(item.name == LEAF and len(ecs) <= 1, 'zero-cap leaf question differs')
            subnet = ecs[0] if ecs else None
            if subnet is not None:
                require(subnet.srclen == subnet.scopelen == 0, 'zero-cap peer prefix differs')
                row['ecs'] = str(ipaddress.ip_network((subnet.address, 0)))
                options = next(record.data for record in record_sections(wire)[2] if record.kind == 41)
                row['ecs_wire'] = options.hex()
            self.pending.put_nowait((subnet, request, send_wire))
        else:
            require(not ecs, 'zero-cap trust-chain query disclosed ECS')
            await self.respond(request, send_wire, self.records['signed'][item.name, item.rdtype])


async def send(client, name, kind, ident, subnet=None):
    options = [] if subnet is None else [dns.edns.ECSOption(*subnet)]
    request = dns.message.make_query(name, kind, want_dnssec=True, payload=1232, options=options)
    request.id = ident
    await asyncio.get_running_loop().sock_sendto(client, request.to_wire(), LISTEN)
    return request


async def receive(client, request, peer, spec, validating, *, expected_address=None, kind=A):
    wire, source = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(client, 8192), 4)
    response = dns.message.from_wire(wire)
    require(source == LISTEN and request.is_response(response) and response.rcode() == 0 and
            bool(response.flags & dns.flags.AD) is validating and response.ednsflags & dns.flags.DO and
            not response.authority and not response.additional and len(response.answer) == 2,
            'zero-cap reply identity, validation or sections differ')
    data, signature = response.answer
    require(data.name == signature.name == LEAF and data.rdtype == kind and
            signature.rdtype == RRSIG and len(data) == len(signature) == 1,
            'zero-cap reply RRsets differ')
    verify_signature((data, signature), LEAF, peer.records['signed'], int(time.time()))
    address = data[0].address if kind == A else None
    require(expected_address is None or address == expected_address, 'zero-cap selected answer differs')
    client_ecs = [o for o in request.options if o.otype == dns.edns.ECS]
    ecs = [o for o in response.options if o.otype == dns.edns.ECS]
    require(len(ecs) == len(client_ecs) and len(response.options) == len(ecs),
            'zero-cap client ECS or diagnostics differ')
    subnet = None
    if ecs:
        option, sent = ecs[0], client_ecs[0]
        require(option.address == sent.address and option.srclen == sent.srclen and option.scopelen == 0,
                'zero-cap caller echo differs')
        subnet = dict(address=option.address, source=option.srclen, scope=0)
    return dict(id=request.id, address=address, kind=to_text(kind), ttl=data.ttl,
                ad=validating, do=True, signatures=[signature[0].algorithm], ecs=subnet,
                independently_verified_signature=True,
                peer_queries=len(peer.queries))


def channel(stack):
    client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    client.bind(('127.0.0.31', 0))
    client.setblocking(False)
    return client


async def authority_control(stack, spec, peer):
    client = channel(stack)
    request = dns.message.make_query(spec['authority']['name'], A, payload=1232)
    request.id = 29999
    await asyncio.get_running_loop().sock_sendto(client, request.to_wire(), LISTEN)
    wire, source = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(client, 4096), 4)
    response = dns.message.from_wire(wire)
    require(source == LISTEN and request.is_response(response) and response.flags == 0x8580 and
            len(response.answer) == 1 and response.answer[0][0].address == spec['authority']['address'] and
            not response.authority and not response.additional and not peer.queries,
            'zero-cap co-hosted authority control differs')
    return dict(rcode=response.rcode(), aa=True, address=response.answer[0][0].address, peer_queries=0)


async def schedule(peer, spec, family, validating, first, expires):
    replies = []
    client_source = spec['clients'][str(family)]
    host = ipaddress.ip_address(client_source).max_prefixlen
    explicit = (client_source, host)
    zero = (spec['source_zero'][str(family)], 0)
    initial = dict(spec['answers'])
    latest = dict(initial)
    with ExitStack() as stack:
        authority = await authority_control(stack, spec, peer)
        bootstrap = channel(stack)
        query = await send(bootstrap, LEAF, DNSKEY, 30000)
        reply = await receive(bootstrap, query, peer, spec, validating, kind=DNSKEY)
        require(reply['ttl'] == spec['long_ttl'], 'zero-cap DNSKEY warm-up TTL differs')
        replies.append(dict(phase='warm-trust', **reply))
        sockets = {kind: channel(stack) for kind in ('global', 'covering')}
        requests = {kind: await send(sockets[kind], LEAF, A, 30001 + index,
                                     None if kind == 'global' else explicit)
                    for index, kind in enumerate(sockets)}
        held = {}
        for _ in range(2):
            item = await asyncio.wait_for(peer.pending.get(), 4)
            kind = 'global' if item[0] is None else 'covering'
            require(kind not in held, 'zero-cap cold requests coalesced or repeated')
            held[kind] = item
        expiry_started = None
        for kind in (first, 'covering' if first == 'global' else 'global'):
            subnet, request, send_wire = held[kind]
            if kind == expires:
                expiry_started = time.monotonic()
            ecs = None if subnet is None else dns.edns.ECSOption(subnet.address, 0, 0)
            await peer.respond(request, send_wire, peer.records[kind][LEAF, A], ecs)
            reply = await receive(sockets[kind], requests[kind], peer, spec, validating,
                                  expected_address=initial[kind])
            replies.append(dict(phase='cold-' + kind, **reply))

        async def warm(phase, kind, subnet):
            client = channel(stack)
            before = len(peer.queries)
            request = await send(client, LEAF, A, 30000 + len(replies), subnet)
            reply = await receive(client, request, peer, spec, validating, expected_address=latest[kind])
            require(len(peer.queries) == before and not peer.pending.qsize(),
                    'zero-cap warm read unexpectedly reached the peer')
            replies.append(dict(phase=phase, **reply))

        for kind, subnet in [('global', None), ('covering', explicit), ('covering', zero)]:
            await warm('warm-' + ('zero' if subnet == zero else kind), kind, subnet)
        deadline = expiry_started + spec['short_ttl'] + spec['expiry_margin_ms'] / 1000
        await asyncio.sleep(max(0, deadline - time.monotonic()))
        survivor = 'covering' if expires == 'global' else 'global'
        await warm('after-expiry-survivor', survivor, None if survivor == 'global' else explicit)
        client = channel(stack)
        request = await send(client, LEAF, A, 30000 + len(replies), None if expires == 'global' else explicit)
        subnet, upstream, send_wire = await asyncio.wait_for(peer.pending.get(), 4)
        require((subnet is None) is (expires == 'global'), 'zero-cap expired lookup used the wrong partition')
        latest[expires] = spec['answers']['refreshed-' + expires]
        await peer.respond(upstream, send_wire, peer.records['refreshed-' + expires][LEAF, A],
                           None if subnet is None else dns.edns.ECSOption(subnet.address, 0, 0))
        reply = await receive(client, request, peer, spec, validating, expected_address=latest[expires])
        replies.append(dict(phase='refresh-expired', **reply))
        for kind, subnet in [('global', None), ('covering', explicit), ('covering', zero)]:
            await warm('warm-refreshed-' + ('zero' if subnet == zero else kind), kind, subnet)
    return authority, replies


async def trial(args):
    require(os.readlink('/proc/self/ns/net') != args.parent_netns and
            [line.split(':', 1)[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'zero-cap coexistence requires a fresh loopback-only namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)
    subprocess.run(['ip', '-6', 'addr', 'add', SOURCE + '/128', 'dev', 'lo', 'nodad'], check=True, capture_output=True)
    spec = json.loads((ROOT / INPUT).read_bytes())
    variants = [(kind, spec['answers'][kind], spec['short_ttl'] if kind == args.expires else spec['long_ttl'])
                for kind in ('global', 'covering')]
    variants.extend((kind, spec['answers'][kind], spec['long_ttl'])
                    for kind in ('refreshed-global', 'refreshed-covering'))
    anchor, records = generate(dict(name=spec['leaf'][:-1], address='192.0.2.99'), int(time.time()),
                               scoped_leaves=variants)
    require(all(chain(records[kind], anchor, int(time.time())) == 'secure' for kind, _, _ in variants),
            'zero-cap independent signed fixture validation failed')
    peer = Peer(records, bool(args.validating))
    root = args.output
    env = certificates(root)
    env['TDNS_SYNTHETIC_CACHE_OBSERVATIONS'] = str(root / 'snapshots.jsonl')
    subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', 'cert.der', '-out', 'cert.pem'],
                   cwd=root, check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / 'cert.pem', root / 'leaf.key')
    context.set_alpn_protocols(['h2' if args.transport == 'doh' else 'dot'])
    local = dict(origin='control.test.', primary='ns.control.test.', serial=1,
                 records=[dict(name=name, type='A', value=spec['authority']['address'], ttl=60)
                          for name in ('ns.control.test.', spec['authority']['name'])])
    (root / 'authority.json').write_text(json.dumps(dict(generation=1, zones=[local])))
    target = dict(mode='https' if args.transport == 'doh' else 'tls', address='[::1]:8854',
                  source=SOURCE, tls_name=CERT_NAME, ecs=True, validate=bool(args.validating), fixture_key=list(anchor))
    config = dict(views=[dict(clients='127.0.0.0/8', default=target)],
                  limits={f'max_ecs_v{args.family}': 0})
    (root / 'resolver.json').write_text(json.dumps(config))
    command = [str(args.daemon), '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:15354',
               '--resolver-config', 'resolver.json', '--authority-config', 'authority.json']
    async with await asyncio.start_server(peer.doh if args.transport == 'doh' else peer.dot,
                                          '::1', 8854, ssl=context):
        log = root / 'daemon.log'
        with service(command, root, log, env) as process:
            for _ in range(300):
                require(process.poll() is None, 'zero-cap daemon exited before readiness')
                if 'DNS listening on 127.0.0.1:15354' in log.read_text():
                    break
                await asyncio.sleep(.01)
            else:
                raise ValueError('zero-cap daemon readiness timed out')
            require(Path(f'/proc/{process.pid}/exe').samefile(args.daemon), 'zero-cap executable differs')
            authority, replies = await schedule(peer, spec, args.family, bool(args.validating), args.first, args.expires)
            await asyncio.sleep(.05)
            require(not peer.errors and peer.pending.empty(), 'zero-cap peer errors or unreleased requests')
            result = dict(transport=args.transport, family=args.family, validating=bool(args.validating),
                          first=args.first, expires=args.expires, repeat=args.repeat, process=process.pid,
                          namespace=os.readlink('/proc/self/ns/net'), outer_namespace=args.parent_netns,
                          interfaces=['lo'],
                          authority=authority, replies=replies, queries=peer.queries,
                          anchor_sha256=hashlib.sha256(anchor).hexdigest(),
                          snapshots=[json.loads(line) for line in (root / 'snapshots.jsonl').read_text().splitlines()]
                          if (root / 'snapshots.jsonl').exists() else [])
    require(process.returncode == 0, 'zero-cap daemon shutdown failed')
    (root / 'report.json').write_text(json.dumps(result, indent=2) + '\n')


def capture(args):
    args.daemon = resolve_capture_path(args.daemon)
    args.output = resolve_capture_path(args.output)
    args.build_info = resolve_capture_path(args.build_info)
    if args.observer_source is not None:
        args.observer_source = resolve_capture_path(args.observer_source)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    capture_inputs = (*SOURCES, *ENVIRONMENT_REQUIREMENTS)
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--', *capture_inputs], cwd=ROOT),
            'commit zero-cap coexistence sources before capture')
    requirement_digests = {path: sha(ROOT / path) for path in ENVIRONMENT_REQUIREMENTS}
    committed_requirement_digests = {
        path: hashlib.sha256(subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT)).hexdigest()
        for path in ENVIRONMENT_REQUIREMENTS
    }
    require(requirement_digests == committed_requirement_digests,
            'zero-cap dependency requirements differ from the committed capture profile')
    args.output.mkdir(parents=True)
    spec = json.loads((ROOT / INPUT).read_bytes())
    record = dict(schema=2, case=spec['case'], schedule=spec['schedule'], source_commit=commit,
                  runtime_source=capture_runtime_source(ROOT, commit),
                  source_sha256={path: sha(ROOT / path) for path in SOURCES},
                  environment_requirements_sha256=requirement_digests,
                  daemon_sha256=sha(args.daemon), role=args.role,
                  tools=dict(dnspython=dns.__version__, cryptography=cryptography.__version__, h2=h2.__version__,
                             hpack=hpack.__version__, hyperframe=hyperframe.__version__),
                  results=[])
    build = json.loads(args.build_info.read_bytes())
    require(build['binary_sha256'] == record['daemon_sha256'] and
            same_runtime_source(ROOT, build['source_commit'], record['source_commit']) and build['role'] == args.role,
            'zero-cap build binding differs from the measured executable')
    record['build'] = build
    if args.role == 'observer':
        expected = overlay((ROOT / POOL).read_text(), (ROOT / PROBE).read_text()).encode()
        require((args.observer_source / POOL).read_bytes() == expected, 'zero-cap observer overlay differs')
        record['overlay_sha256'] = hashlib.sha256(expected).hexdigest()
    for transport, family, validating, first, expires, repeat in profiles(spec):
        folder = args.output / f'{transport}-v{family}-{int(validating)}-{first}-{expires}-{repeat}'
        folder.mkdir()
        command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B',
                   str(Path(__file__)), 'trial', '--daemon', str(args.daemon), '--output', str(folder),
                   '--parent-netns', os.readlink('/proc/self/ns/net'), '--transport', transport,
                   '--family', str(family), '--validating', str(int(validating)), '--first', first,
                   '--expires', expires, '--repeat', repeat]
        with (folder / 'worker.log').open('wb') as log:
            subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=20)
        record['results'].append(json.loads((folder / 'report.json').read_bytes()))
        print(folder.name, 'verified', flush=True)
    require(sha(args.daemon) == record['daemon_sha256'], 'zero-cap executable changed during capture')
    (args.output / 'report.json').write_text(json.dumps(record, indent=2) + '\n')
    print(args.output / 'report.json', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest='operation', required=True)
    for mode in ('capture', 'trial'):
        sub = subparsers.add_parser(mode)
        sub.add_argument('--daemon', type=Path, required=True)
        sub.add_argument('--output', type=Path, required=True)
        if mode == 'capture':
            sub.add_argument('--role', choices=('stock', 'observer'), required=True)
            sub.add_argument('--observer-source', type=Path)
            sub.add_argument('--build-info', type=Path, required=True)
        else:
            sub.add_argument('--parent-netns', required=True)
            sub.add_argument('--transport', choices=('dot', 'doh'), required=True)
            sub.add_argument('--family', type=int, choices=(4, 6), required=True)
            sub.add_argument('--validating', type=int, choices=(0, 1), required=True)
            sub.add_argument('--first', choices=('global', 'covering'), required=True)
            sub.add_argument('--expires', choices=('global', 'covering'), required=True)
            sub.add_argument('--repeat', choices=('a', 'b'), required=True)
    args = parser.parse_args()
    if args.operation == 'trial':
        asyncio.run(trial(args))
    else:
        capture(args)
