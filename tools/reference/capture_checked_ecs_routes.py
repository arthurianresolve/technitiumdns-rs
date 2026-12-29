"""Capture the frozen six-query CD/checked schedule on isolated native route positions."""

import argparse
import asyncio
from contextlib import AsyncExitStack, ExitStack
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import time

import cryptography
import dns
import dns.edns
import dns.flags
import dns.message
from dns.rdatatype import A, DNSKEY, DS, RRSIG, to_text
import h2

import capture_encrypted_zero_denial as encrypted
import capture_signed_zero_denial as base
from checked_ecs_routes_case import ROOT, load_spec, profiles, runner_source, source_paths
from checked_ecs_routes_fixture import generate, signature_valid
from check_bind_ipv6_forwarding import service
from independent_dnssec import LEAF
from observe_s05_cache import POOL, PROBE, overlay, sha
from replay_daemon_dnssec import certificates
from replay_resolver_service import forwarding_zone, require
from replay_signed_ecs_overlap import Peer as StreamPeer
from runtime_source import capture_runtime_source, same_runtime_source, validate_runtime_source
from zero_coexist_original import materialize_runner


PRIMARY, FALLBACK, PORT = encrypted.PRIMARY, encrypted.FALLBACK, encrypted.PORT


class Peer(encrypted.Peer, asyncio.DatagramProtocol):
    def __init__(self, spec, args, common, pair, *, fallback=False):
        super().__init__(spec, args, common, pair, None, fallback=fallback)
        self.tasks = set()

    def connection_made(self, transport):
        self.transport = transport

    def error_received(self, error):
        self.errors.append(repr(error))

    def connection_lost(self, error):
        if error is not None:
            self.errors.append(repr(error))

    def datagram_received(self, wire, source):
        async def send(packet):
            self.transport.sendto(packet, source)
        async def receive():
            try:
                await self.receive(wire, source[0], send, 'udp')
            except Exception as error:
                self.errors.append(repr(error))
        task = asyncio.create_task(receive())
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def tcp(self, reader, writer):
        connection = len(self.connections)
        self.connections.append(dict(connection=connection, tls=None, alpn=None,
                                     source=writer.get_extra_info('peername')[0], requests=0))
        token = encrypted.CONNECTION.set(connection)
        try:
            await StreamPeer.dot(self, reader, writer)
        finally:
            encrypted.CONNECTION.reset(token)

    async def receive(self, wire, source, send_wire, transport):
        query = dns.message.from_wire(wire)
        question, = query.question
        require(source == '127.0.0.1' and query.flags & dns.flags.RD, 'checked route peer source or RD differs')
        reply = dns.message.make_response(query, recursion_available=True)
        if self.fallback:
            require(question.name.to_text() in (self.spec['fallback']['name'], self.spec['fallback']['rule_name']) and
                    question.rdtype == A and not query.options, 'checked route fallback received a workload request')
            reply.answer.append(dns.rrset.from_text(question.name, 0, 'IN', 'A', self.spec['fallback']['address']))
        else:
            options = [option for option in query.options if option.otype == dns.edns.ECS]
            others = [option for option in query.options if option.otype != dns.edns.ECS]
            require(all(option.otype == 5 and option.to_wire() == bytes([8, 10, 13, 14, 15])
                        for option in others) and len(others) <= 1,
                    'checked route unexpected upstream EDNS option')
            response_options = []
            if question.rdtype == A:
                require(question.name == LEAF and len(options) == 1, 'checked route leaf name or ECS missing')
                option, = options
                config = self.spec['clients'][str(self.args.family)]
                networks = {str(ipaddress.ip_network((address, config['maximum']), strict=False))
                            for address in config['addresses']}
                require(option.srclen == config['maximum'] and option.scopelen == 0 and
                        str(ipaddress.ip_network((option.address, option.srclen))) in networks,
                        'checked route upstream cap or network differs')
                response_options = [dns.edns.ECSOption(option.address, option.srclen, config['maximum']),
                                    dns.edns.EDEOption(self.spec['diagnostic']['code'])]
                reply.answer.extend(self.positive)
            else:
                require(not options and question.rdtype in (DNSKEY, DS), 'checked route chain leaked ECS')
                reply.answer.extend(self.common[question.name, question.rdtype])
            reply.use_edns(payload=1232, ednsflags=query.ednsflags & dns.flags.DO, options=response_options)
        packet = reply.to_wire()
        options = [option for option in query.options if option.otype == dns.edns.ECS]
        row = dict(name=question.name.to_text(), type=to_text(question.rdtype), source=source,
                   rd=True, cd=bool(query.flags & dns.flags.CD), do=bool(query.ednsflags & dns.flags.DO),
                   options=[dict(code=int(option.otype), data=option.to_wire().hex()) for option in query.options],
                   ecs=None if not options else dict(address=options[0].address, source=options[0].srclen,
                                                     scope=options[0].scopelen),
                   query_sha256=hashlib.sha256(wire).hexdigest(), reply_sha256=hashlib.sha256(packet).hexdigest())
        self.queries.append(row)
        connection = None if transport == 'udp' else encrypted.CONNECTION.get()
        base.record_raw(self.args.output, 'fallback-exchange' if self.fallback else 'peer-exchange',
                        connection=connection, query_hex=wire.hex(), response_hex=packet.hex())
        if transport != 'udp':
            self.connections[connection]['requests'] += 1
            self.exchanges.append(dict(connection=connection, transport='tcp' if self.args.transport == 'tcp' else transport,
                                       query_sha256=row['query_sha256'], reply_sha256=row['reply_sha256']))
        await send_wire(packet)


def query_for(spec, family, index):
    config = spec['clients'][str(family)]
    query = dns.message.make_query(spec['name'], A, want_dnssec=True, payload=spec['udp_limit'],
                                   options=[dns.edns.ECSOption(config['addresses'][index], config['source'])])
    query.id = spec['first_id'] + index
    if spec['queries'][index]['cd']:
        query.flags |= dns.flags.CD
    return query


async def schedule(peer, args, process=None):
    spec, replies, retained = peer.spec, [], []
    with ExitStack() as stack:
        authority = await base.native.authority_control(stack, spec, peer)
        client = base.native.channel(stack)
        for index, step in enumerate(spec['queries']):
            query = query_for(spec, args.family, index)
            await asyncio.get_running_loop().sock_sendto(client, query.to_wire(), base.native.LISTEN)
            wire, source = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(client, 8192), 5)
            reply = dns.message.from_wire(wire)
            base.record_raw(args.output, 'client-exchange', phase=step['phase'],
                            query_hex=query.to_wire().hex(), response_hex=wire.hex())
            require(source == base.native.LISTEN and query.is_response(reply) and not reply.authority and
                    not reply.additional, f'checked route client correlation or sections differ: {reply}')
            ecs, ede = [], []
            for option in reply.options:
                if option.otype == dns.edns.ECS:
                    ecs.append(dict(address=option.address, source=option.srclen, scope=option.scopelen))
                else:
                    require(option.otype == dns.edns.EDE, 'checked route unknown client diagnostic')
                    payload = option.to_wire()
                    ede.append(dict(code=int.from_bytes(payload[:2], 'big'), text=payload[2:].decode()))
            require(len(ecs) <= 1, 'checked route duplicate client ECS')
            answers = []
            for rrset in reply.answer:
                require(len(rrset) == 1 and rrset.name == LEAF, 'checked route unexpected answer owner or count')
                row = dict(name=rrset.name.to_text(), type=to_text(rrset.rdtype), ttl=rrset.ttl)
                if rrset.rdtype == A:
                    row['address'] = rrset[0].address
                else:
                    require(rrset.rdtype == RRSIG, 'checked route unexpected answer type')
                    data, = [value for value in reply.answer if value.rdtype == rrset[0].type_covered]
                    row.update(covered=to_text(rrset[0].type_covered), algorithm=rrset[0].algorithm,
                               independently_valid=signature_valid((data, rrset), peer.common))
                    require(row['independently_valid'] is (args.scenario == 'signed_ecs'),
                            'checked route returned an unexpected signature')
                answers.append(row)
            await asyncio.sleep(spec['observation_ms'] / 1000)
            replies.append(dict(phase=step['phase'], id=query.id, rcode=reply.rcode(),
                                ad=bool(reply.flags & dns.flags.AD), cd=bool(reply.flags & dns.flags.CD),
                                do=bool(reply.ednsflags & dns.flags.DO), answers=answers, ede=ede,
                                ecs=None if not ecs else ecs[0], peer_queries=len(peer.queries),
                                query_sha256=hashlib.sha256(query.to_wire()).hexdigest(),
                                reply_sha256=hashlib.sha256(wire).hexdigest()))
            if process is not None:
                retained.append(await base.snapshot(process, args.output))
    return authority, replies, retained


def native_settings(args, spec, anchor):
    local = dict(origin='control.test.', primary='ns.control.test.', serial=1,
                 records=[dict(name=name, type='A', value=spec['authority']['address'], ttl=60)
                          for name in ('ns.control.test.', spec['authority']['name'])])
    mode = dict(udp='udp', tcp='tcp', dot='tls', doh='https')[args.transport]
    selected = dict(mode=mode, address=f'{PRIMARY}:{PORT}', ecs=True, validate=True, fixture_key=list(anchor))
    fallback = dict(mode=mode, address=f'{FALLBACK}:{PORT}', validate=False)
    if args.transport in ('dot', 'doh'):
        selected['tls_name'] = fallback['tls_name'] = spec['tls_name']
    view = dict(clients='127.0.0.0/8', default=selected if args.position == 'default' else fallback)
    zones = [local]
    if args.position == 'conditional':
        view['rules'] = [dict(domains=[spec['zone'][:-1]], target=selected)]
    elif args.position == 'native':
        view['rules'] = [dict(domains=[spec['zone'][:-1], 'rule-control.test'], target=fallback)]
        view['forwarders'] = [dict(name='blue', target=selected)]
        zones.append(forwarding_zone(spec['zone'][:-1]))
    (args.output / 'authority.json').write_text(json.dumps(dict(generation=1, zones=zones)))
    (args.output / 'resolver.json').write_text(json.dumps(dict(views=[view], limits={
        f'max_ecs_v{args.family}': spec['clients'][str(args.family)]['maximum']})))
    return [str(args.daemon), '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:15354',
            '--resolver-config', 'resolver.json', '--authority-config', 'authority.json']


async def trial(args):
    require(os.readlink('/proc/self/ns/net') != args.parent_netns and
            [row.split(':', 1)[0].strip() for row in Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'checked route capture requires a fresh loopback-only namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)
    spec = load_spec()
    anchor, common, pair = generate(spec, args.scenario, int(time.time()))
    env = dict(os.environ)
    context, certificate = None, None
    if args.transport in ('dot', 'doh'):
        env = certificates(args.output)
        subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', 'cert.der', '-out', 'cert.pem'],
                       cwd=args.output, check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(args.output / 'cert.pem', args.output / 'leaf.key')
        context.set_alpn_protocols(['dot' if args.transport == 'dot' else 'h2'])
        certificate = sha(args.output / 'cert.der')
    peer, fallback = (Peer(spec, args, common, pair, fallback=value) for value in (False, True))
    controls, header = [], None
    async with AsyncExitStack() as servers:
        for address, instance in ((PRIMARY, peer), (FALLBACK, fallback)):
            if args.transport == 'udp':
                transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(lambda: instance,
                                                                                       local_addr=(address, PORT))
                servers.callback(transport.close)
            else:
                server = await asyncio.start_server(getattr(instance, args.transport), address, PORT, ssl=context)
                await servers.enter_async_context(server)
        if args.role == 'original':
            adapted = spec | dict(names={args.scenario: spec['name']})
            baseline, command, original_env = base.original_settings(args, adapted, common)
            inputs = json.loads((args.output / 'inputs.json').read_bytes())
            inputs.update(transport=dict(udp='udp', tcp='tcp', dot='tls', doh='https')[args.transport],
                          zone='' if args.position == 'legacy' else spec['zone'][:-1],
                          peer=(f'https://{spec["tls_name"]}:{PORT}/dns-query ({PRIMARY}:{PORT})' if args.transport == 'doh'
                                else f'{spec["tls_name"]}:{PORT} ({PRIMARY}:{PORT})' if args.transport == 'dot'
                                else f'{PRIMARY}:{PORT}'))
            (args.output / 'inputs.json').write_text(json.dumps(inputs, indent=2) + '\n')
            original_env.update({key: env[key] for key in ('SSL_CERT_FILE', 'SSL_CERT_DIR') if key in env})
            with (args.output / 'original.stderr').open('wb') as error:
                process = await asyncio.create_subprocess_exec(*command, env=original_env, stdin=asyncio.subprocess.PIPE,
                                                               stdout=asyncio.subprocess.PIPE, stderr=error)
                try:
                    header = await base.read_json(process.stdout)
                    base.record_raw(args.output, 'identity', value=header)
                    require(header['process'] == process.pid and header['validation'] is True and
                            header['assemblies'] == baseline['provenance']['assemblies'],
                            'checked route original loaded-assembly or validation identity differs')
                    authority, replies, retained = await schedule(peer, args, process)
                    process.stdin.write(b'stop\n')
                    await process.stdin.drain()
                    require(await asyncio.wait_for(process.wait(), 5) == 0, 'checked route original shutdown failed')
                finally:
                    if process.returncode is None:
                        process.kill()
                        await process.wait()
            require(not (args.output / 'original.stderr').read_bytes(), 'checked route original emitted an error')
        else:
            command = native_settings(args, spec, anchor)
            log = args.output / 'daemon.log'
            env['TDNS_SYNTHETIC_CACHE_OBSERVATIONS'] = str(args.output / 'snapshots.jsonl')
            with service(command, args.output, log, env) as process:
                for _ in range(300):
                    require(process.poll() is None, 'checked route daemon exited before readiness')
                    if 'DNS listening on 127.0.0.1:15354' in log.read_text():
                        break
                    await asyncio.sleep(.01)
                else:
                    raise ValueError('checked route daemon readiness timed out')
                require(Path(f'/proc/{process.pid}/exe').samefile(args.daemon), 'checked route executable differs')
                if args.position != 'default':
                    controls.append(await encrypted.fallback_control(spec, fallback, args.output,
                                                                      spec['fallback']['name'], 30998))
                    if args.position == 'native':
                        controls.append(await encrypted.fallback_control(spec, fallback, args.output,
                                                                          spec['fallback']['rule_name'], 30999))
                authority, replies, retained = await schedule(peer, args)
            require(process.returncode == 0, 'checked route daemon shutdown failed')
        await asyncio.sleep(.05)
        require(not peer.errors and not fallback.errors and not peer.tasks and not fallback.tasks,
                f'checked route peer failed: {peer.errors}; {fallback.errors}')
        snapshots = ([json.loads(line) for line in (args.output / 'snapshots.jsonl').read_text().splitlines()]
                     if (args.output / 'snapshots.jsonl').exists() else [])
        control_names = {spec['fallback']['name'], spec['fallback']['rule_name']}
        record = dict(transport=args.transport, family=args.family, scenario=args.scenario, repeat=args.repeat,
                      process=process.pid, authority=authority, replies=replies, queries=peer.queries,
                      retained=retained, snapshots=[row for row in snapshots if row['name'] not in control_names],
                      route_controls=controls, fallback_queries=fallback.queries, fallback_connections=fallback.connections,
                      fallback_exchanges=fallback.exchanges,
                      fallback_snapshots=[row for row in snapshots if row['name'] in control_names],
                      connections=peer.connections, encrypted_exchanges=peer.exchanges, fixture_chain_verified=True,
                      fixture_leaf_valid=args.scenario == 'signed_ecs', anchor_sha256=hashlib.sha256(anchor).hexdigest(),
                      certificate_sha256=certificate, namespace=os.readlink('/proc/self/ns/net'),
                      outer_namespace=args.parent_netns, interfaces=['lo'], raw_capture_sha256=sha(args.output / 'raw.jsonl'),
                      loaded_assemblies=None if header is None else
                      {row['identity'].split(', ', 1)[0]: row['sha256'] for row in header['assemblies']},
                      runtime=None if header is None else header['runtime'],
                      framework=None if header is None else header['framework'])
        (args.output / 'report.json').write_text(json.dumps(record, indent=2) + '\n')


def capture(args):
    args.output.mkdir(parents=True, exist_ok=False)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    paths = source_paths(commit)
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT),
            'commit checked route sources before measuring')
    record = dict(schema=1, case=load_spec()['case'], schedule=load_spec()['schedule'], role=args.role,
                  position=args.position, source_commit=commit, source_sha256={path: sha(ROOT / path) for path in paths},
                  tools=dict(dnspython=dns.__version__, cryptography=cryptography.__version__, h2=h2.__version__,
                             python=sys.version.split()[0], openssl=ssl.OPENSSL_VERSION,
                             openssl_cli=subprocess.check_output(['openssl', 'version'], text=True).strip()), results=[])
    if args.role == 'original':
        source = args.output / 'source'
        materialize_runner(commit, source)
        (source / 'Program.cs').write_text(runner_source((source / 'Program.cs').read_text(), args.position))
        (source / 'ResolverSignedEcsScopes.cs').write_bytes((ROOT / base.OBSERVER).read_bytes())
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
        require(args.position != 'legacy', 'legacy is an original-only parent-fixture control')
        record.update(runtime_source=capture_runtime_source(ROOT, commit), daemon_sha256=sha(args.daemon),
                      build=json.loads(args.build_info.read_bytes()))
        validate_runtime_source(record['build']['runtime_source'], ROOT, record['build']['source_commit'])
        require(record['build']['binary_sha256'] == record['daemon_sha256'] and
                same_runtime_source(ROOT, record['build']['source_commit'], commit)
                and record['build']['role'] == args.role,
                'checked route build identity differs')
        if args.role == 'observer':
            expected = overlay((ROOT / POOL).read_text(), (ROOT / PROBE).read_text()).encode()
            require((args.observer_source / POOL).read_bytes() == expected, 'checked route observer overlay differs')
            record['overlay_sha256'] = hashlib.sha256(expected).hexdigest()
    for transport, family, scenario, repeat in profiles(load_spec(), args.position):
        folder = args.output / f'{transport}-v{family}-{scenario}-{repeat}'
        folder.mkdir()
        command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B', str(Path(__file__)),
                   'trial', '--role', args.role, '--position', args.position, '--transport', transport,
                   '--family', str(family), '--scenario', scenario, '--repeat', repeat, '--output', str(folder),
                   '--parent-netns', os.readlink('/proc/self/ns/net')]
        command += (['--dotnet', str(args.dotnet), '--runner', str(args.output / 'bin')] if args.role == 'original'
                    else ['--daemon', str(args.daemon)])
        with (folder / 'worker.log').open('wb') as log:
            subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=25)
        record['results'].append(json.loads((folder / 'report.json').read_bytes()))
        print(args.position, folder.name, 'captured', flush=True)
    require(all(sha(ROOT / path) == checksum for path, checksum in record['source_sha256'].items()) and
            subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip() == commit and
            not subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT),
            'checked route sources changed during capture')
    require((record['runner_sha256'] == sha(args.output / 'bin/ResolverValidation.dll')) if args.role == 'original'
            else record['daemon_sha256'] == sha(args.daemon), 'checked route executable changed during capture')
    (args.output / 'report.json').write_text(json.dumps(record, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='operation', required=True)
    for mode in ('capture', 'trial'):
        sub = modes.add_parser(mode)
        sub.add_argument('--role', choices=('stock', 'observer', 'original'), required=True)
        sub.add_argument('--position', choices=('default', 'conditional', 'native', 'legacy'), required=True)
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
            sub.add_argument('--transport', choices=('udp', 'tcp', 'dot', 'doh'), required=True)
            sub.add_argument('--family', type=int, choices=(4, 6), required=True)
            sub.add_argument('--scenario', choices=('signed_ecs', 'altered_signature_ecs'), required=True)
            sub.add_argument('--repeat', choices=('a', 'b'), required=True)
    args = parser.parse_args()
    args.validating = 1
    args.kind = getattr(args, 'scenario', None)
    if args.operation == 'trial':
        asyncio.run(trial(args))
    else:
        capture(args)
