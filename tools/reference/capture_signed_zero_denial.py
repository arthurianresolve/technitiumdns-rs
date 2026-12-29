"""Capture signed scoped TTL-zero denial schedules on isolated loopback peers."""

import argparse
import asyncio
from contextlib import ExitStack
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

import cryptography
import dns
import dns.dnssec
import dns.edns
import dns.flags
import dns.message
import dns.rcode
from dns.rdatatype import A, DNSKEY, DS, NSEC, RRSIG, SOA, to_text
import h2

from capture_original_zero_coexistence import read_json, record_raw, snapshot
from check_bind_ipv6_forwarding import service
from independent_dnssec import LEAF, verify as verify_signature
from observe_s05_cache import POOL, PROBE, overlay, sha
import replay_zero_coexistence as native
from replay_resolver_service import require
from runtime_source import capture_runtime_source, same_runtime_source, validate_runtime_source
from signed_zero_denial_case import ROOT, SOURCES, load_spec, profiles, runner_source, source_paths
from signed_zero_denial_fixture import generate
from zero_coexist_original import materialize_runner


PEER = ('127.0.0.11', 53011)
REFERENCE = ROOT / 'evidence/s05/resolver-validation-ecs-reference.json'
OBSERVER = 'tools/reference/signed_zero_denial_original.cs'




class Peer(asyncio.DatagramProtocol):
    def __init__(self, spec, args, common, positive, denial):
        self.spec, self.args = spec, args
        self.common, self.positive, self.denial = common, positive, denial
        self.current = 'broad'
        self.queries, self.errors, self.tasks = [], [], set()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, wire, source):
        task = asyncio.create_task(self.receive(wire, source))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def receive(self, wire, source):
        try:
            query = dns.message.from_wire(wire)
            question, = query.question
            options = [option for option in query.options if option.otype == dns.edns.ECS]
            validating = bool(self.args.validating)
            do = bool(query.ednsflags & dns.flags.DO)
            cd = bool(query.flags & dns.flags.CD)
            require(source[0] == self.spec.get('peer_source', '127.0.0.1') and query.flags & dns.flags.RD and
                    cd is validating and do is (validating or self.args.role != 'original'),
                    'signed zero-denial peer source or flags differ')
            reply = dns.message.make_response(query, recursion_available=True)
            ecs = None
            if question.rdtype == A:
                require(question.name.to_text() == self.spec['names'][self.args.kind] and len(options) == 1,
                        'signed zero-denial leaf question or ECS differs')
                config = self.spec['clients'][str(self.args.family)]
                option, = options
                require(option.srclen == config['maximum'] and option.scopelen == 0,
                        'signed zero-denial outbound cap differs')
                expected_source = config['disjoint' if self.current in ('disjoint', 'unexpected-disjoint-refetch')
                                         else 'covered']
                network = ipaddress.ip_network((expected_source, config['maximum']), strict=False)
                require(ipaddress.ip_address(option.address) == network.network_address,
                        'signed zero-denial selected upstream scope differs')
                scope = config['broad_scope'] if self.current == 'broad' else config['maximum']
                ecs = dns.edns.ECSOption(option.address, option.srclen, scope)
                if self.current == 'deny':
                    reply.set_rcode(dns.rcode.NXDOMAIN if self.args.kind == 'nxdomain' else dns.rcode.NOERROR)
                    reply.authority.extend(self.denial)
                else:
                    reply.answer.extend(self.positive[self.current])
            else:
                require(not options and question.rdtype in (DNSKEY, DS),
                        'signed zero-denial trust-chain query differs or disclosed ECS')
                reply.answer.extend(self.common[question.name, question.rdtype])
            reply.use_edns(payload=1232, ednsflags=dns.flags.DO if do else 0,
                           options=[] if ecs is None else [ecs])
            response = reply.to_wire()
            self.queries.append(dict(name=question.name.to_text(), type=to_text(question.rdtype),
                                     source=source[0], rd=True, cd=cd, do=do,
                                     ecs=None if not options else dict(address=options[0].address,
                                         source=options[0].srclen, scope=options[0].scopelen),
                                     query_sha256=hashlib.sha256(wire).hexdigest(),
                                     reply_sha256=hashlib.sha256(response).hexdigest()))
            record_raw(self.args.output, 'peer-exchange', query_hex=wire.hex(), response_hex=response.hex())
            self.transport.sendto(response, source)
        except Exception as error:
            self.errors.append(repr(error))


def rrsets(records, common):
    rows = []
    for data in records:
        row = dict(name=data.name.to_text(), type=to_text(data.rdtype), ttl=data.ttl, count=len(data))
        require(len(data) == 1, 'signed zero-denial client RRset count differs')
        item = data[0]
        if data.rdtype == A:
            row['address'] = item.address
        elif data.rdtype == DNSKEY:
            row['algorithm'] = item.algorithm
        elif data.rdtype == SOA:
            row['minimum'] = item.minimum
        elif data.rdtype == NSEC:
            row.update(next=item.next.to_text(), types=item.to_text().split()[1:])
        elif data.rdtype == RRSIG:
            row.update(algorithm=item.algorithm, covered=to_text(item.type_covered))
            covered, = [value for value in records if value.name == data.name and value.rdtype == item.type_covered]
            verify_signature((covered, data), LEAF, common, int(time.time()))
            row['independently_verified'] = True
        else:
            raise ValueError('unexpected client RRset in signed zero-denial schedule')
        rows.append(row)
    return rows


async def receive(client, query, peer, phase):
    wire, source = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(client, 8192), 5)
    record_raw(peer.args.output, 'client-exchange', phase=phase,
               query_hex=query.to_wire().hex(), response_hex=wire.hex())
    reply = dns.message.from_wire(wire)
    require(source == native.LISTEN and query.is_response(reply) and not reply.additional and
            bool(reply.flags & dns.flags.AD) is bool(peer.args.validating),
            f'signed zero-denial client correlation or validation differs at {phase}: {reply}; {peer.errors}')
    options = [option for option in reply.options if option.otype == dns.edns.ECS]
    require(len(options) <= 1, 'signed zero-denial reply has repeated ECS')
    other_options = [option for option in reply.options if option.otype != dns.edns.ECS]
    require(not other_options, 'signed zero-denial reply has unexpected diagnostics')
    expected_rcode = dns.rcode.NXDOMAIN if phase == 'deny-covered' and peer.args.kind == 'nxdomain' else 0
    require(reply.rcode() == expected_rcode, f'signed zero-denial client RCODE differs at {phase}: {reply}')
    answers, authority = rrsets(reply.answer, peer.common), rrsets(reply.authority, peer.common)
    if phase == 'deny-covered':
        require(not answers and any(row['type'] == 'SOA' for row in authority),
                'signed zero-denial was replaced by a stale positive answer')
        if peer.args.role != 'original':
            require(all(row['ttl'] == 0 for row in authority), 'Rust signed zero-denial retained a positive TTL')
    else:
        expected = 'DNSKEY' if phase == 'warm-trust' else 'A'
        data, = [row for row in answers if row['type'] == expected]
        require(not authority, 'signed zero-denial positive reply has authority data')
        if expected == 'A':
            label = {'prime-broad': 'broad', 'prime-disjoint': 'disjoint',
                     'read-covered': 'refreshed', 'read-disjoint': 'disjoint'}[phase]
            require(data['address'] == peer.spec['answers'][label],
                    'signed zero-denial lost the live sibling or reused stale data')
    ecs = None if not options else dict(address=options[0].address, source=options[0].srclen,
                                       scope=options[0].scopelen)
    return dict(phase=phase, id=query.id, rcode=reply.rcode(), ad=bool(reply.flags & dns.flags.AD),
                do=bool(reply.ednsflags & dns.flags.DO), answers=answers, authority=authority,
                ecs=ecs, peer_queries=len(peer.queries),
                wire_sha256=dict(query=hashlib.sha256(query.to_wire()).hexdigest(),
                                 reply=hashlib.sha256(wire).hexdigest()))


async def schedule(peer, args, process=None):
    spec, replies, retained = peer.spec, [], []
    family = spec['clients'][str(args.family)]
    with ExitStack() as stack:
        authority = await native.authority_control(stack, spec, peer)
        client = native.channel(stack)
        query = await native.send(client, LEAF, DNSKEY, 31000)
        replies.append(await receive(client, query, peer, 'warm-trust'))
        if process is not None:
            retained.append(await snapshot(process, args.output))
        phases = [('prime-broad', 'broad', 'covered'), ('prime-disjoint', 'disjoint', 'disjoint'),
                  ('deny-covered', 'deny', 'covered'), ('read-covered', 'refreshed', 'covered'),
                  ('read-disjoint', 'unexpected-disjoint-refetch', 'disjoint')]
        broad_started = None
        for index, (phase, variant, source) in enumerate(phases, 1):
            if phase == 'deny-covered':
                due = broad_started + spec['short_ttl'] + spec['expiry_margin_ms'] / 1000
                await asyncio.sleep(max(0, due - time.monotonic()))
            peer.current = variant
            query = await native.send(client, spec['names'][args.kind], A, 31000 + index,
                                      (family[source], family['source']))
            replies.append(await receive(client, query, peer, phase))
            if phase == 'prime-broad':
                broad_started = time.monotonic()
            await asyncio.sleep(spec['observation_ms'] / 1000)
            if process is not None:
                retained.append(await snapshot(process, args.output))
        return authority, replies, retained


def original_settings(args, spec, common, *, copy_function=shutil.copy2):
    root = args.output
    binary = root / 'bin'
    shutil.copytree(args.runner, binary, copy_function=copy_function)
    key = common[dns.name.root, DNSKEY][0][0]
    ds = dns.dnssec.make_ds(dns.name.root, key, 'SHA256')
    (binary / 'root-anchors.xml').write_text(
        f'<TrustAnchor><KeyDigest><KeyTag>{ds.key_tag}</KeyTag><Algorithm>15</Algorithm>'
        f'<DigestType>2</DigestType><Digest>{ds.digest.hex()}</Digest></KeyDigest></TrustAnchor>')
    baseline = json.loads(REFERENCE.read_bytes())
    inputs = dict(name=spec['names'][args.kind][:-1], zone=spec['zone'][:-1], case='S05-ECS-001',
                  signed_scope_view=0, peer='127.0.0.11:53011', ecs_family=args.family,
                  max_source=spec['clients'][str(args.family)]['maximum'], observation_ms=0,
                  first_id=1, udp_limit=1232,
                  bouncy_castle_sha256=next(row['sha256'] for row in baseline['provenance']['assemblies']
                                           if row['identity'].startswith('BouncyCastle.Cryptography, ')),
                  trials=[dict(scenario=spec['schedule'], validation=bool(args.validating))])
    (root / 'inputs.json').write_text(json.dumps(inputs, indent=2) + '\n')
    (root / 'config').mkdir()
    command = [str(args.dotnet), str(binary / 'ResolverValidation.dll'), args.parent_netns,
               str(ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'),
               str(ROOT / 'evidence/s04/core-wire-reference.json'), str(root / 'inputs.json'), '0',
               str(root / 'config'), str(root / 'unused-trace')]
    env = dict(os.environ, NO_PROXY='*', DOTNET_ROOT=str(args.dotnet.parent),
               DOTNET_CLI_HOME=str(root / 'cli'), DOTNET_NOLOGO='1', DOTNET_CLI_TELEMETRY_OPTOUT='1')
    return baseline, command, env


async def trial(args):
    require(os.readlink('/proc/self/ns/net') != args.parent_netns and
            [line.split(':', 1)[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'signed zero-denial needs a fresh loopback-only namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)
    spec = load_spec()
    anchor, common, positive, denial = generate(spec, args.kind, int(time.time()))
    peer = Peer(spec, args, common, positive, denial)
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(lambda: peer, local_addr=PEER)
    header = None
    try:
        if args.role == 'original':
            baseline, command, env = original_settings(args, spec, common)
            with (args.output / 'original.stderr').open('wb') as error:
                process = await asyncio.create_subprocess_exec(*command, env=env, stdin=asyncio.subprocess.PIPE,
                                                               stdout=asyncio.subprocess.PIPE, stderr=error)
                try:
                    header = await read_json(process.stdout)
                    record_raw(args.output, 'identity', value=header)
                    require(header['process'] == process.pid and header['validation'] is bool(args.validating) and
                            header['assemblies'] == baseline['provenance']['assemblies'],
                            'signed zero-denial original assembly or validation identity differs')
                    authority, replies, retained = await schedule(peer, args, process)
                    process.stdin.write(b'stop\n')
                    await process.stdin.drain()
                    require(await asyncio.wait_for(process.wait(), 5) == 0, 'original signed zero-denial shutdown failed')
                finally:
                    if process.returncode is None:
                        process.kill()
                        await process.wait()
                require(not (args.output / 'original.stderr').read_bytes(), 'original signed zero-denial emitted an error')
        else:
            local = dict(origin='control.test.', primary='ns.control.test.', serial=1,
                         records=[dict(name=name, type='A', value=spec['authority']['address'], ttl=60)
                                  for name in ('ns.control.test.', spec['authority']['name'])])
            (args.output / 'authority.json').write_text(json.dumps(dict(generation=1, zones=[local])))
            target = dict(mode='udp', address='127.0.0.11:53011', ecs=True,
                          validate=bool(args.validating), fixture_key=list(anchor))
            config = dict(views=[dict(clients='127.0.0.0/8', default=target)],
                          limits={f'max_ecs_v{args.family}': spec['clients'][str(args.family)]['maximum'],
                                  'stale_secs': spec['stale_window'], 'stale_wait_ms': 1000})
            (args.output / 'resolver.json').write_text(json.dumps(config))
            command = [str(args.daemon), '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:15354',
                       '--resolver-config', 'resolver.json', '--authority-config', 'authority.json']
            log = args.output / 'daemon.log'
            env = dict(os.environ, TDNS_SYNTHETIC_CACHE_OBSERVATIONS=str(args.output / 'snapshots.jsonl'))
            with service(command, args.output, log, env) as process:
                for _ in range(300):
                    require(process.poll() is None, 'signed zero-denial daemon exited before readiness')
                    if 'DNS listening on 127.0.0.1:15354' in log.read_text():
                        break
                    await asyncio.sleep(.01)
                else:
                    raise ValueError('signed zero-denial daemon readiness timed out')
                require(Path(f'/proc/{process.pid}/exe').samefile(args.daemon), 'signed zero-denial executable differs')
                authority, replies, retained = await schedule(peer, args)
            require(process.returncode == 0, 'signed zero-denial daemon shutdown failed')
        require(not peer.errors and not peer.tasks, f'signed zero-denial peer failed: {peer.errors}')
        result = dict(family=args.family, validating=bool(args.validating), kind=args.kind, repeat=args.repeat,
                      process=process.pid, authority=authority, replies=replies, queries=peer.queries,
                      fixture_chain_verified=True, anchor_sha256=hashlib.sha256(anchor).hexdigest(),
                      namespace=os.readlink('/proc/self/ns/net'), outer_namespace=args.parent_netns, interfaces=['lo'],
                      raw_capture_sha256=sha(args.output / 'raw.jsonl'), retained=retained,
                      snapshots=[json.loads(line) for line in (args.output / 'snapshots.jsonl').read_text().splitlines()]
                      if (args.output / 'snapshots.jsonl').exists() else [],
                      loaded_assemblies=None if header is None else
                      {row['identity'].split(', ', 1)[0]: row['sha256'] for row in header['assemblies']})
        (args.output / 'report.json').write_text(json.dumps(result, indent=2) + '\n')
    finally:
        transport.close()
        (args.output / 'peer-diagnostic.json').write_text(json.dumps(dict(queries=peer.queries, errors=peer.errors), indent=2) + '\n')


def capture(args):
    args.output.mkdir(parents=True, exist_ok=False)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    paths = source_paths(commit)
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT),
            'commit signed zero-denial capture sources before measuring')
    record = dict(schema=1, case=load_spec()['case'], schedule=load_spec()['schedule'], role=args.role,
                  source_commit=commit, source_sha256={path: sha(ROOT / path) for path in paths},
                  tools=dict(dnspython=dns.__version__, cryptography=cryptography.__version__, h2=h2.__version__), results=[])
    if args.role == 'original':
        source = args.output / 'source'
        materialize_runner(commit, source)
        (source / 'Program.cs').write_text(runner_source((source / 'Program.cs').read_text()))
        (source / 'ResolverSignedEcsScopes.cs').write_bytes((ROOT / OBSERVER).read_bytes())
        env = dict(os.environ, DOTNET_ROOT=str(args.dotnet.parent), DOTNET_CLI_HOME=str(args.output / 'cli'),
                   DOTNET_NOLOGO='1', DOTNET_CLI_TELEMETRY_OPTOUT='1')
        command = [str(args.dotnet), 'build', str(source / 'ResolverValidation.csproj'), '-c', 'Release',
                   '-p:RestoreLockedMode=true', '-p:Deterministic=true', '-p:EnableSourceLink=false',
                   '-p:ReferenceBin=' + str(args.reference_bin), '-o', str(args.output / 'bin')]
        with (args.output / 'build.log').open('wb') as log:
            subprocess.run(command, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=180)
        record.update(runner_overlay_sha256=sha(source / 'Program.cs'), observer_sha256=sha(source / 'ResolverSignedEcsScopes.cs'),
                      runner_sha256=sha(args.output / 'bin/ResolverValidation.dll'),
                      sdk=subprocess.check_output([str(args.dotnet), '--version'], env=env, text=True).strip())
    else:
        record.update(runtime_source=capture_runtime_source(ROOT, commit), daemon_sha256=sha(args.daemon),
                      build=json.loads(args.build_info.read_bytes()))
        validate_runtime_source(record['build']['runtime_source'], ROOT, record['build']['source_commit'])
        require(record['build']['binary_sha256'] == record['daemon_sha256'] and
                same_runtime_source(ROOT, record['build']['source_commit'], commit) and
                record['build']['role'] == args.role, 'signed zero-denial build identity differs')
        if args.role == 'observer':
            expected = overlay((ROOT / POOL).read_text(), (ROOT / PROBE).read_text()).encode()
            require((args.observer_source / POOL).read_bytes() == expected, 'signed zero-denial observer overlay differs')
            record['overlay_sha256'] = hashlib.sha256(expected).hexdigest()
    for family, validating, kind, repeat in profiles(load_spec()):
        folder = args.output / f'v{family}-{int(validating)}-{kind}-{repeat}'
        folder.mkdir()
        command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B',
                   str(Path(__file__)), 'trial', '--role', args.role, '--family', str(family),
                   '--validating', str(int(validating)), '--kind', kind, '--repeat', repeat,
                   '--output', str(folder), '--parent-netns', os.readlink('/proc/self/ns/net')]
        if args.role == 'original':
            command += ['--dotnet', str(args.dotnet), '--runner', str(args.output / 'bin')]
        else:
            command += ['--daemon', str(args.daemon)]
        with (folder / 'worker.log').open('wb') as log:
            subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=25)
        record['results'].append(json.loads((folder / 'report.json').read_bytes()))
        print(folder.name, 'captured', flush=True)
    require(all(sha(ROOT / path) == digest for path, digest in record['source_sha256'].items()) and
            subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip() == commit and
            not subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT),
            'signed zero-denial sources changed during capture')
    require((record['runner_sha256'] == sha(args.output / 'bin/ResolverValidation.dll')) if args.role == 'original'
            else record['daemon_sha256'] == sha(args.daemon), 'signed zero-denial binary changed during capture')
    (args.output / 'report.json').write_text(json.dumps(record, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='operation', required=True)
    for mode in ('capture', 'trial'):
        sub = modes.add_parser(mode)
        sub.add_argument('--role', choices=('stock', 'observer', 'original'), required=True)
        sub.add_argument('--output', type=Path, required=True)
        sub.add_argument('--daemon', type=Path)
        sub.add_argument('--dotnet', type=Path)
        if mode == 'capture':
            sub.add_argument('--reference-bin', type=Path)
            sub.add_argument('--build-info', type=Path)
            sub.add_argument('--observer-source', type=Path)
        else:
            sub.add_argument('--runner', type=Path)
            sub.add_argument('--parent-netns', required=True)
            sub.add_argument('--family', type=int, choices=(4, 6), required=True)
            sub.add_argument('--validating', type=int, choices=(0, 1), required=True)
            sub.add_argument('--kind', choices=('nxdomain', 'nodata'), required=True)
            sub.add_argument('--repeat', choices=('a', 'b'), required=True)
    args = parser.parse_args()
    if args.operation == 'trial':
        asyncio.run(trial(args))
    else:
        capture(args)
