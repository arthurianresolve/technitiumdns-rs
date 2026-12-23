"""Compare the pinned original on the frozen native zero-cap lifecycle inputs."""

import argparse
import asyncio
from contextlib import ExitStack
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import time

import cryptography
import dns
import dns.dnssec
import dns.edns
import dns.flags
import dns.message
from dns.rdatatype import A, DNSKEY, RRSIG, to_text
import h2

from independent_dnssec import LEAF, chain, generate, verify as verify_signature
from observe_s05_cache import sha
from policy_report_wire import record_sections
from replay_daemon_dnssec import certificates
from replay_resolver_service import require
import replay_zero_coexistence as native
from zero_coexist_case import INPUT, ROOT, load_spec, profiles
from zero_coexist_original import runner_overlay, source_paths


REFERENCE = ROOT / 'evidence/s05/resolver-validation-ecs-reference.json'


def record_raw(root, event, **values):
    with (root / 'raw.jsonl').open('a') as output:
        output.write(json.dumps(dict(event=event, **values)) + '\n')


class Peer(native.Peer):
    def __init__(self, records, validating, root):
        super().__init__(records, validating)
        self.root = root

    async def receive(self, wire, source, send_wire, transport):
        request = dns.message.from_wire(wire)
        item, = request.question
        subnets = [o for o in request.options if o.otype == dns.edns.ECS]
        require(source == '::1' and bool(request.flags & dns.flags.RD) and
                bool(request.flags & dns.flags.CD) is self.validating and
                bool(request.ednsflags & dns.flags.DO) is self.validating,
                f'original zero-cap peer source or flags differ: source={source}, '
                f'RD={bool(request.flags & dns.flags.RD)}, CD={bool(request.flags & dns.flags.CD)}, '
                f'DO={bool(request.ednsflags & dns.flags.DO)}, type={to_text(item.rdtype)}')
        row = dict(source=source, name=item.name.to_text(), type=to_text(item.rdtype),
                   ecs=None, transport=transport, rd=True, cd=self.validating, do=self.validating)
        self.queries.append(row)
        async def traced_send(response):
            record_raw(self.root, 'peer-exchange', source=source, transport=transport,
                       query_hex=wire.hex(), response_hex=response.hex())
            await send_wire(response)
        if item.rdtype == A:
            require(item.name == LEAF and len(subnets) <= 1, 'original zero-cap leaf question differs')
            ecs = subnets[0] if subnets else None
            if ecs is not None:
                require(ecs.srclen == ecs.scopelen == 0, 'original zero-cap peer prefix differs')
                row['ecs'] = str(ipaddress.ip_network((ecs.address, 0)))
                options = next(r.data for r in record_sections(wire)[2] if r.kind == 41)
                row['ecs_wire'] = options.hex()
            self.pending.put_nowait((ecs, request, traced_send))
        else:
            require(not subnets, 'original trust-chain query disclosed ECS')
            await self.respond(request, traced_send, self.records['signed'][item.name, item.rdtype])


async def read_json(stream):
    line = await asyncio.wait_for(stream.readline(), 5)
    require(line, 'original zero-cap observation stream closed')
    return json.loads(line)


async def snapshot(process, root):
    process.stdin.write(b'snapshot\n')
    await process.stdin.drain()
    observed = await read_json(process.stdout)
    record_raw(root, 'cache-snapshot', value=observed)
    return observed


async def receive(client, query, peer, validating, process, phase, *, kind=A):
    wire, source = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(client, 8192), 4)
    record_raw(peer.root, 'client-exchange', phase=phase,
               query_hex=query.to_wire().hex(), response_hex=wire.hex())
    response = dns.message.from_wire(wire)
    require(source == native.LISTEN and query.is_response(response) and response.rcode() == 0 and
            bool(response.flags & dns.flags.AD) is validating and not response.authority and
            not response.additional and len(response.answer) in (1, 2),
            f'original zero-cap reply identity, AD or sections differ: {phase}: {response}; peer={peer.errors}')
    data = response.answer[0]
    require(data.name == LEAF and data.rdtype == kind and len(data) == 1,
            'original zero-cap client data RRset differs')
    algorithms = []
    if len(response.answer) == 2:
        signature = response.answer[1]
        require(signature.name == LEAF and signature.rdtype == RRSIG and len(signature) == 1,
                'original zero-cap signature RRset differs')
        verify_signature((data, signature), LEAF, peer.records['signed'], int(time.time()))
        algorithms = [signature[0].algorithm]
    require(not validating or algorithms == [15], 'original checked reply lost its valid signature')
    ecs = [option for option in response.options if option.otype == dns.edns.ECS]
    require(len(ecs) <= 1 and len(response.options) == len(ecs), 'original zero-cap diagnostics differ')
    option = ecs[0] if ecs else None
    return dict(phase=phase, id=query.id, kind=to_text(kind),
                address=data[0].address if kind == A else None,
                ttl=data.ttl, ad=bool(response.flags & dns.flags.AD),
                do=bool(response.ednsflags & dns.flags.DO), signatures=algorithms,
                independently_verified_signature=bool(algorithms),
                ecs=dict(address=option.address, source=option.srclen, scope=option.scopelen) if option else None,
                request_ecs=[dict(address=o.address, source=o.srclen, scope=o.scopelen)
                             for o in query.options if o.otype == dns.edns.ECS],
                peer_queries=len(peer.queries), retained=await snapshot(process, peer.root),
                wire_sha256=dict(query=hashlib.sha256(query.to_wire()).hexdigest(),
                                 reply=hashlib.sha256(wire).hexdigest()))


async def schedule(peer, spec, args, process):
    replies = []
    source = spec['clients'][str(args.family)]
    explicit = (source, ipaddress.ip_address(source).max_prefixlen)
    zero = (spec['source_zero'][str(args.family)], 0)
    current = dict(global_='global', covering='covering')
    def variant(kind):
        return current['global_' if kind == 'global' else kind]
    async def respond(held):
        ecs, query, send_wire = held
        kind = 'global' if ecs is None else 'covering'
        await peer.respond(query, send_wire, peer.records[variant(kind)][LEAF, A],
                           None if ecs is None else dns.edns.ECSOption(ecs.address, 0, 0))

    with ExitStack() as stack:
        authority = await native.authority_control(stack, spec, peer)
        bootstrap = native.channel(stack)
        query = await native.send(bootstrap, LEAF, DNSKEY, 30000)
        replies.append(await receive(bootstrap, query, peer, bool(args.validating), process, 'warm-trust', kind=DNSKEY))
        sockets = {kind: native.channel(stack) for kind in ('global', 'covering')}
        requests = {kind: await native.send(sockets[kind], LEAF, A, 30001 + index,
                                            None if kind == 'global' else explicit)
                    for index, kind in enumerate(sockets)}
        held = {}
        for _ in range(2):
            item = await asyncio.wait_for(peer.pending.get(), 4)
            kind = 'global' if item[0] is None else 'covering'
            require(kind not in held, 'original zero-cap cold requests coalesced or repeated')
            held[kind] = item
        for kind in (args.first, 'covering' if args.first == 'global' else 'global'):
            if kind == args.expires:
                expiry_started = time.monotonic()
            await respond(held[kind])
            replies.append(await receive(sockets[kind], requests[kind], peer, bool(args.validating), process,
                                         'cold-' + kind))

        async def exchange(phase, subnet):
            client = native.channel(stack)
            query = await native.send(client, LEAF, A, 30000 + len(replies), subnet)
            read = asyncio.create_task(receive(client, query, peer, bool(args.validating), process, phase))
            extra = asyncio.create_task(peer.pending.get())
            try:
                await asyncio.wait((read, extra), return_when=asyncio.FIRST_COMPLETED)
                if extra.done():
                    require(not read.done(), 'original reply raced an unexpected leaf request')
                    await respond(extra.result())
                replies.append(await read)
            finally:
                for task in (read, extra):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(read, extra, return_exceptions=True)

        for phase, subnet in [('warm-global', None), ('warm-covering', explicit), ('warm-zero', zero)]:
            await exchange(phase, subnet)
        deadline = expiry_started + spec['short_ttl'] + spec['expiry_margin_ms'] / 1000
        await asyncio.sleep(max(0, deadline - time.monotonic()))
        survivor = 'covering' if args.expires == 'global' else 'global'
        await exchange('after-expiry-survivor', None if survivor == 'global' else explicit)
        current['global_' if args.expires == 'global' else args.expires] = 'refreshed-' + args.expires
        await exchange('refresh-expired', None if args.expires == 'global' else explicit)
        for phase, subnet in [('warm-refreshed-global', None), ('warm-refreshed-covering', explicit),
                              ('warm-refreshed-zero', zero)]:
            await exchange(phase, subnet)
    return authority, replies


async def trial(args):
    require(os.readlink('/proc/self/ns/net') != args.parent_netns and
            [line.split(':', 1)[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'original zero-cap capture requires a fresh loopback-only namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)
    subprocess.run(['ip', '-6', 'addr', 'add', native.SOURCE + '/128', 'dev', 'lo', 'nodad'], check=True, capture_output=True)
    spec, root = load_spec(), args.output
    variants = [(kind, spec['answers'][kind], spec['short_ttl'] if kind == args.expires else spec['long_ttl'])
                for kind in ('global', 'covering')]
    variants.extend((kind, spec['answers'][kind], spec['long_ttl'])
                    for kind in ('refreshed-global', 'refreshed-covering'))
    anchor, records = generate(dict(name=spec['leaf'][:-1], address='192.0.2.99'), int(time.time()), scoped_leaves=variants)
    require(all(chain(records[kind], anchor, int(time.time())) == 'secure' for kind, _, _ in variants),
            'original zero-cap independent fixture chain failed')
    baseline = json.loads(REFERENCE.read_bytes())
    binary = root / 'bin'
    shutil.copytree(args.runner, binary)
    key = records['signed'][dns.name.root, DNSKEY][0][0]
    ds = dns.dnssec.make_ds(dns.name.root, key, 'SHA256')
    (binary / 'root-anchors.xml').write_text(
        f'<TrustAnchor><KeyDigest><KeyTag>{ds.key_tag}</KeyTag><Algorithm>15</Algorithm>'
        f'<DigestType>2</DigestType><Digest>{ds.digest.hex()}</Digest></KeyDigest></TrustAnchor>')
    env = dict(certificates(root), NO_PROXY='*', DOTNET_ROOT=str(args.dotnet.parent),
               DOTNET_CLI_HOME=str(root / 'cli'), DOTNET_NOLOGO='1', DOTNET_CLI_TELEMETRY_OPTOUT='1')
    subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', 'cert.der', '-out', 'cert.pem'],
                   cwd=root, check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / 'cert.pem', root / 'leaf.key')
    context.set_alpn_protocols(['h2' if args.transport == 'doh' else 'dot'])
    host = native.CERT_NAME
    endpoint = f'https://{host}:8854/dns-query ([::1]:8854)' if args.transport == 'doh' else f'{host}:8854 ([::1]:8854)'
    inputs = dict(name=spec['leaf'][:-1], zone='example.com', case=spec['case'], signed_scope_view=0,
                  transport='https' if args.transport == 'doh' else 'tls', peer=endpoint, ecs_family=args.family,
                  max_source=0, observation_ms=0, first_id=1, udp_limit=1232,
                  bouncy_castle_sha256=next(r['sha256'] for r in baseline['provenance']['assemblies']
                                           if r['identity'].startswith('BouncyCastle.Cryptography, ')),
                  trials=[dict(scenario=spec['schedule'], validation=bool(args.validating))])
    (root / 'inputs.json').write_text(json.dumps(inputs, indent=2) + '\n')
    (root / 'config').mkdir()
    peer = Peer(records, bool(args.validating), root)
    command = [str(args.dotnet), str(binary / 'ResolverValidation.dll'), args.parent_netns,
               str(ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'),
               str(ROOT / 'evidence/s04/core-wire-reference.json'), str(root / 'inputs.json'), '0',
               str(root / 'config'), str(root / 'unused-trace')]
    async with await asyncio.start_server(peer.doh if args.transport == 'doh' else peer.dot,
                                          '::1', 8854, ssl=context):
        with (root / 'reference.stderr').open('wb') as error:
            process = await asyncio.create_subprocess_exec(*command, env=env, stdin=asyncio.subprocess.PIPE,
                                                           stdout=asyncio.subprocess.PIPE, stderr=error)
            try:
                header = await read_json(process.stdout)
                record_raw(root, 'identity', value=header)
                require(header['process'] == process.pid and header['validation'] is bool(args.validating) and
                        header['assemblies'] == baseline['provenance']['assemblies'],
                        'original zero-cap loaded assemblies or validation differ')
                authority, replies = await schedule(peer, spec, args, process)
                await asyncio.sleep(.05)
                require(not peer.errors and peer.pending.empty(), f'original zero-cap peer errors: {peer.errors}')
                process.stdin.write(b'stop\n')
                await process.stdin.drain()
                require(await asyncio.wait_for(process.wait(), 5) == 0, 'original zero-cap shutdown failed')
                require(not (root / 'reference.stderr').read_bytes(), 'original zero-cap process emitted an error')
            except Exception:
                (root / 'peer-diagnostic.json').write_text(json.dumps(dict(queries=peer.queries, errors=peer.errors), indent=2) + '\n')
                raise
            finally:
                if process.returncode is None:
                    process.kill()
                    await process.wait()
    result = dict(transport=args.transport, family=args.family, validating=bool(args.validating), first=args.first,
                  expires=args.expires, repeat=args.repeat, process=process.pid, authority=authority,
                  namespace=os.readlink('/proc/self/ns/net'), outer_namespace=args.parent_netns, interfaces=['lo'],
                  fixture_chain_verified=True, anchor_sha256=hashlib.sha256(anchor).hexdigest(),
                  raw_capture_sha256=sha(root / 'raw.jsonl'),
                  loaded_assemblies={r['identity'].split(', ', 1)[0]: r['sha256'] for r in header['assemblies']},
                  replies=replies, queries=peer.queries)
    (root / 'report.json').write_text(json.dumps(result, indent=2) + '\n')


def capture(args):
    args.output.mkdir(parents=True)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    paths = source_paths(commit)
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT),
            'commit original zero-cap capture sources before measuring')
    source = args.output / 'source'
    shutil.copytree(ROOT / 'tools/reference/ResolverValidation', source,
                    ignore=shutil.ignore_patterns('obj', 'bin'))
    program = source / 'Program.cs'
    program.write_text(runner_overlay(program.read_text()))
    env = dict(os.environ, DOTNET_ROOT=str(args.dotnet.parent), DOTNET_CLI_HOME=str(args.output / 'cli'),
               DOTNET_NOLOGO='1', DOTNET_CLI_TELEMETRY_OPTOUT='1')
    command = [str(args.dotnet), 'build', str(source / 'ResolverValidation.csproj'), '-c', 'Release',
               '-p:RestoreLockedMode=true', '-p:Deterministic=true', '-p:EnableSourceLink=false',
               '-p:ReferenceBin=' + str(args.reference_bin), '-o', str(args.output / 'bin')]
    with (args.output / 'build.log').open('wb') as log:
        subprocess.run(command, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=180)
    record = dict(schema=1, case='S05-ECS-001', schedule=load_spec()['schedule'], source_commit=commit,
                  source_sha256={path: sha(ROOT / path) for path in paths}, runner_sha256=sha(args.output / 'bin/ResolverValidation.dll'),
                  runner_overlay_sha256=sha(program), sdk=subprocess.check_output([str(args.dotnet), '--version'], env=env, text=True).strip(),
                  tools=dict(dnspython=dns.__version__, cryptography=cryptography.__version__, h2=h2.__version__), results=[])
    for transport, family, validating, first, expires, repeat in profiles(load_spec()):
        folder = args.output / f'{transport}-v{family}-{int(validating)}-{first}-{expires}-{repeat}'
        folder.mkdir()
        command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B',
                   str(Path(__file__)), 'trial', '--dotnet', str(args.dotnet), '--runner', str(args.output / 'bin'),
                   '--output', str(folder), '--parent-netns', os.readlink('/proc/self/ns/net'),
                   '--transport', transport, '--family', str(family), '--validating', str(int(validating)),
                   '--first', first, '--expires', expires, '--repeat', repeat]
        with (folder / 'worker.log').open('wb') as log:
            subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=25)
        record['results'].append(json.loads((folder / 'report.json').read_bytes()))
        print(folder.name, 'verified', flush=True)
    require(all(sha(ROOT / path) == digest for path, digest in record['source_sha256'].items()) and
            subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip() == commit and
            not subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT),
            'original zero-cap sources changed during capture')
    require(record['runner_sha256'] == sha(args.output / 'bin/ResolverValidation.dll'), 'original zero-cap runner changed')
    (args.output / 'report.json').write_text(json.dumps(record, indent=2) + '\n')
    print(args.output / 'report.json', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='operation', required=True)
    for mode in ('capture', 'trial'):
        sub = modes.add_parser(mode)
        sub.add_argument('--dotnet', type=Path, required=True)
        sub.add_argument('--output', type=Path, required=True)
        if mode == 'capture':
            sub.add_argument('--reference-bin', type=Path, required=True)
        else:
            sub.add_argument('--runner', type=Path, required=True)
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
