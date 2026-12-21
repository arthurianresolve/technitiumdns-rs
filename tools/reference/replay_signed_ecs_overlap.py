"""Capture Q043 signed overlapping scopes over native DoT in isolated namespaces."""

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
import tempfile
import time

import cryptography
import dns.edns
import dns.flags
import dns.message
from dns.rdatatype import A, RRSIG, to_text

from check_bind_ipv6_forwarding import build_daemon, service, sha256
from check_signed_ecs_overlap import CLIENTS, NAME, SOURCES, SUBNETS, TTL, answer, check_trial, verify
from independent_dnssec import LEAF, chain, generate, verify as verify_signature
from observe_bind_ecs_views import POOL, PROBE, ROOT, git, overlay
from replay_daemon_dnssec import certificates
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import require
from runtime_source import capture_runtime_source


class Peer:
    def __init__(self, records):
        self.records = records
        self.queries = []
        self.pending = asyncio.Queue()
        self.errors = []

    async def handle(self, reader, writer):
        try:
            source = writer.get_extra_info('peername')[0]
            view = SOURCES.index(source)
            while not reader.at_eof():
                size = int.from_bytes(await reader.readexactly(2))
                query = dns.message.from_wire(await reader.readexactly(size))
                item, = query.question
                subnet = [o for o in query.options if o.otype == dns.edns.ECS]
                require(query.flags & dns.flags.RD and query.flags & dns.flags.CD
                        and query.ednsflags & dns.flags.DO, 'unexpected validation flags on DoT peer')
                self.queries.append(dict(source=source, name=item.name.to_text(),
                                         type=to_text(item.rdtype), ecs=None))
                if item.rdtype == A:
                    ecs, = subnet
                    require(item.name == LEAF and ecs.scopelen == 0, 'unexpected scoped A query')
                    self.queries[-1]['ecs'] = str(ipaddress.ip_network((ecs.address, ecs.srclen)))
                    self.pending.put_nowait((view, ecs, query, writer))
                else:
                    require(not subnet, 'ECS reached a trust-chain query')
                    await self.respond(query, writer, self.records['signed'][item.name, item.rdtype])
        except asyncio.IncompleteReadError as error:
            if error.partial:
                self.errors.append('truncated DoT request')
        except Exception as error:
            self.errors.append(str(error))
        finally:
            writer.close()

    @staticmethod
    async def respond(query, writer, records, ecs=None):
        reply = dns.message.make_response(query, recursion_available=True)
        reply.answer.extend(records)
        if ecs is not None:
            reply.use_edns(options=[ecs])
        wire = reply.to_wire()
        writer.write(len(wire).to_bytes(2) + wire)
        await writer.drain()


async def send(client, destination, address):
    option = dns.edns.ECSOption(address, ipaddress.ip_address(address).max_prefixlen)
    message = dns.message.make_query(LEAF, A, want_dnssec=True, payload=1232, options=[option])
    await asyncio.get_running_loop().sock_sendto(client, message.to_wire(), destination)
    return message


async def read(client, destination, query, peer, phase, view, started):
    wire, source = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(client, 4096), 4)
    reply = dns.message.from_wire(wire)
    require(source == destination and query.is_response(reply)
            and reply.flags & dns.flags.AD and not reply.authority and not reply.additional,
            'signed overlap reply source, authentication or sections differ')
    rrset, signature = reply.answer
    require(rrset.name == signature.name == LEAF and rrset.rdtype == A and signature.rdtype == RRSIG
            and len(rrset) == len(signature) == 1, 'signed overlap reply records differ')
    verify_signature((rrset, signature), LEAF, peer.records['signed'], int(time.time()))
    ecs, = reply.options
    request_ecs, = query.options
    require(ecs.otype == dns.edns.ECS and ecs.address == request_ecs.address
            and ecs.srclen == request_ecs.srclen, 'signed overlap reply ECS echo differs')
    return dict(phase=phase, view=view, client=ecs.address, address=rrset[0].address, scope=ecs.scopelen,
                ttl=rrset.ttl, ad=True, rcode=reply.rcode(), peer_queries=len(peer.queries),
                elapsed_ms=(time.monotonic_ns() - started) // 1_000_000)


async def read_schedule(peer, destination, family, first):
    lower, upper, broad, narrow = SUBNETS[family]
    cap_networks = {str(ipaddress.ip_network((address, narrow), strict=False)): variant
                    for address, variant in ((lower, 'narrow'), (upper, 'broad'))}
    scopes = dict(narrow=narrow, broad=broad)
    order = (first, next(v for v in scopes if v != first))
    replies = []
    started = time.monotonic_ns()
    # Use fresh sockets per view while allowing both A requests to remain pending.
    for view, source in enumerate(CLIENTS):
        with ExitStack() as stack:
            sockets = {}
            for name in scopes:
                client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                client.bind((source, 0))
                client.setblocking(False)
                sockets[name] = client
            sent = {name: await send(sockets[name], destination, address)
                    for name, address in (('narrow', lower), ('broad', upper))}
            held = {}
            for _ in sent:
                observed_view, ecs, query, writer = await asyncio.wait_for(peer.pending.get(), 4)
                network = str(ipaddress.ip_network((ecs.address, ecs.srclen)))
                require(observed_view == view and ecs.srclen == narrow and network in cap_networks,
                        'wrong cold DoT peer query or route')
                held[cap_networks[network]] = (ecs, query, writer)
            for name in order:
                ecs, query, writer = held[name]
                await peer.respond(query, writer, peer.records[f'{view}-{name}'][LEAF, A],
                                   dns.edns.ECSOption(ecs.address, ecs.srclen, scopes[name]))
                replies.append(await read(sockets[name], destination, sent[name], peer, 'cold', view, started))
    for phase in ('overlap', 'expiry'):
        if phase == 'expiry':
            latest = max(row['elapsed_ms'] for row in replies if row['phase'] == 'cold'
                         and row['scope'] == narrow)
            age = (time.monotonic_ns() - started) / 1e9 - latest / 1000
            await asyncio.sleep(max(0, TTL['narrow'] + 0.1 - age))
        for view, source in enumerate(CLIENTS):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind((source, 0))
                client.setblocking(False)
                query = await send(client, destination, lower)
                replies.append(await read(client, destination, query, peer, phase, view, started))
    await asyncio.sleep(0.05)
    require(not peer.errors and peer.pending.empty(), f'unexpected DoT peer work: {peer.errors}')
    return replies


async def trial(daemon, family, first, observed):
    require_isolated_namespace()
    for source in SOURCES:
        subprocess.run(['ip', '-6', 'addr', 'add', source + '/128', 'dev', 'lo', 'nodad'], check=True)
    now = int(time.time())
    variants = [(f'{view}-{kind}', answer(view, kind), ttl)
                for view in range(len(CLIENTS)) for kind, ttl in TTL.items()]
    anchor, records = generate(dict(name=NAME[:-1], address='192.0.2.99'), now, scoped_leaves=variants)
    for label, _, _ in variants:
        require(chain(records[label], anchor, now) == 'secure', 'independent scope signature check failed')
    peer = Peer(records)
    with tempfile.TemporaryDirectory() as path:
        root = Path(path)
        env = certificates(root)
        subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', 'cert.der', '-out', 'cert.pem'],
                       cwd=root, check=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / 'cert.pem', root / 'leaf.key')
        context.set_alpn_protocols(['dot'])
        async with await asyncio.start_server(peer.handle, '::1', 8854, ssl=context):
            views = [dict(clients=client + '/32', require_pq_dnssec=bool(view), default=dict(
                mode='tls', address='[::1]:8854', source=SOURCES[view], tls_name='peer.lab.example.com',
                ecs=True, validate=True, fixture_key=list(anchor))) for view, client in enumerate(CLIENTS)]
            config = dict(views=views, limits={f'max_ecs_v{family}': SUBNETS[family][3]})
            (root / 'resolver.json').write_text(json.dumps(config))
            log = root / 'daemon.log'
            command = [daemon, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:15354',
                       '--resolver-config', 'resolver.json']
            with service(command, root, log, env) as process:
                for _ in range(100):
                    require(process.poll() is None, 'signed overlap daemon exited before readiness')
                    if 'DNS listening on 127.0.0.1:15354' in log.read_text():
                        break
                    await asyncio.sleep(0.01)
                else:
                    raise ValueError('signed overlap daemon readiness timed out')
                require(Path(f'/proc/{process.pid}/exe').samefile(daemon), 'unexpected daemon executable')
                replies = await read_schedule(peer, ('127.0.0.1', 15354), family, first)
            marker = 'synthetic-bind-ecs-cache '
            rows = [json.loads(line.removeprefix(marker)) for line in log.read_text().splitlines()
                    if line.startswith(marker)]
            result = dict(family=family, first=first, daemon_pid=process.pid, replies=replies,
                          namespace=os.readlink('/proc/self/ns/net'),
                          outer_namespace=os.environ['TDNS_STALE_PARENT_NETNS'],
                          anchor_sha256=hashlib.sha256(anchor).hexdigest(),
                          queries=peer.queries, cache=rows)
            check_trial(result, observed)
            return result


def capture():
    commit = git('rev-parse', 'HEAD')
    runtime = capture_runtime_source(ROOT, commit)
    require(not git('status', '--porcelain', '--untracked-files=all', '--', 'tools/reference'),
            'commit signed overlap tools before measuring')
    record = dict(case='S05-ECS-001', transport='dot', source_commit=commit, runtime_source=runtime,
                  tools_tree=git('rev-parse', f'{commit}:tools/reference'),
                  dnspython=dns.__version__, cryptography=cryptography.__version__)
    env = dict(os.environ, TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net'))
    with tempfile.TemporaryDirectory(prefix='signed-ecs-overlap-') as scratch:
        worktree = Path(scratch) / 'source'
        git('worktree', 'add', '--detach', str(worktree), commit)
        try:
            for role in ('stock', 'observer'):
                target = worktree / POOL
                if role == 'observer':
                    target.write_text(overlay(target.read_text(), (worktree / PROBE).read_text()))
                    record['overlay_sha256'] = sha256(target)
                daemon = build_daemon(worktree)
                digest = sha256(daemon)
                trials = []
                for family in SUBNETS:
                    for first in TTL:
                        for _ in range(2):
                            command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                                       '-B', __file__, '--daemon', daemon, '--family', str(family),
                                       '--first', first]
                            if role == 'observer':
                                command.append('--observe')
                            trials.append(json.loads(subprocess.check_output(command, timeout=30, env=env)))
                require(sha256(daemon) == digest, 'signed overlap daemon executable changed')
                record[role] = dict(daemon_sha256=digest, trials=trials)
        finally:
            git('worktree', 'remove', '--force', str(worktree))
    require(git('rev-parse', 'HEAD') == commit
            and not git('status', '--porcelain', '--untracked-files=all', '--', 'tools/reference'),
            'signed overlap capture tools changed')
    verify(record)
    return record


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--daemon', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--family', type=int, choices=SUBNETS, help=argparse.SUPPRESS)
    parser.add_argument('--first', choices=TTL, help=argparse.SUPPRESS)
    parser.add_argument('--observe', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    result = asyncio.run(trial(args.daemon.resolve(), args.family, args.first, args.observe)) if args.daemon else capture()
    print(json.dumps(result, separators=(',', ':')))
