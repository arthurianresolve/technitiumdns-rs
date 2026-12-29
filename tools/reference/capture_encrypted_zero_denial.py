"""Replay the frozen scoped denial workload over native DoT and DoH/2 routes."""

import argparse
import asyncio
from contextvars import ContextVar
import hashlib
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
import dns.rrset
from dns.rdatatype import A
import h2

import capture_signed_zero_denial as base
import encrypted_zero_denial_case as default_case
from encrypted_zero_denial_case import ROOT
from check_bind_ipv6_forwarding import service
from observe_s05_cache import POOL, PROBE, overlay, sha
from replay_daemon_dnssec import certificates
from replay_resolver_service import forwarding_zone, require
from replay_signed_ecs_overlap import Peer as StreamPeer
from runtime_source import capture_runtime_source, same_runtime_source, validate_runtime_source
from signed_zero_denial_fixture import generate
from zero_coexist_original import materialize_runner


PRIMARY = '127.0.0.11'
FALLBACK = '127.0.0.12'
PORT = 8854
CONNECTION = ContextVar('encrypted_zero_denial_connection')


def endpoint(address, port):
    return f'[{address}]:{port}' if ':' in address else f'{address}:{port}'


class PacketSink:
    def __init__(self):
        self.packets = []

    def sendto(self, packet, source):
        self.packets.append(packet)


class Peer(StreamPeer):
    def __init__(self, spec, args, common, positive, denial, *, fallback=False):
        super().__init__({})
        self.spec, self.args = spec, args
        self.common, self.positive, self.denial = common, positive, denial
        self.current, self.fallback = 'broad', fallback
        self.connections, self.exchanges = [], []

    async def connected(self, method, reader, writer):
        try:
            secure = writer.get_extra_info('ssl_object')
            protocol = 'dot' if method == 'dot' else 'h2'
            connection = len(self.connections)
            identity = dict(connection=connection, tls=secure.version(), alpn=secure.selected_alpn_protocol(),
                            source=writer.get_extra_info('peername')[0], requests=0)
            self.connections.append(identity)
            base.record_raw(self.args.output, 'fallback-connection' if self.fallback else 'connection',
                            value=dict(identity))
            require(secure.version() == 'TLSv1.3' and
                    secure.selected_alpn_protocol() in ((None, 'dot') if protocol == 'dot' else ('h2',)),
                    f'encrypted zero-denial TLS version or ALPN differs: {identity}')
            token = CONNECTION.set(connection)
            try:
                await (super().dot(reader, writer) if method == 'dot' else super().doh(reader, writer))
            finally:
                CONNECTION.reset(token)
        except Exception as error:
            self.errors.append(repr(error))
            writer.close()
        finally:
            path = self.args.output / ('fallback-peer-status.json' if self.fallback else 'selected-peer-status.json')
            path.write_text(json.dumps(dict(queries=self.queries, errors=self.errors), indent=2) + '\n')

    async def dot(self, reader, writer):
        await self.connected('dot', reader, writer)

    async def doh(self, reader, writer):
        await self.connected('doh', reader, writer)

    async def receive(self, wire, source, send_wire, transport):
        connection = CONNECTION.get()
        base.record_raw(self.args.output, 'fallback-encrypted-query' if self.fallback else 'encrypted-query',
                        connection=connection, source=source, query_hex=wire.hex())
        if self.fallback:
            query = dns.message.from_wire(wire)
            question, = query.question
            require(source == self.spec.get('peer_source', '127.0.0.1') and question.name.to_text() in
                    (self.spec['fallback']['name'], self.spec['fallback']['rule_name']) and
                    question.rdtype == A and not query.options, 'encrypted zero-denial unexpected fallback query')
            response = dns.message.make_response(query, recursion_available=True)
            response.answer.append(dns.rrset.from_text(question.name, self.spec['fallback']['ttl'], 'IN', 'A',
                                                       self.spec['fallback']['address']))
            packet = response.to_wire()
            self.queries.append(dict(name=question.name.to_text(), type='A', source=source,
                                     query_sha256=hashlib.sha256(wire).hexdigest(),
                                     reply_sha256=hashlib.sha256(packet).hexdigest()))
            base.record_raw(self.args.output, 'fallback-exchange', query_hex=wire.hex(), response_hex=packet.hex())
        else:
            # Each request owns its sink, including multiplexed HTTP/2 streams.
            delegate = base.Peer(self.spec, self.args, self.common, self.positive, self.denial)
            delegate.current, delegate.queries, delegate.errors = self.current, self.queries, self.errors
            sink = PacketSink()
            delegate.transport = sink
            await delegate.receive(wire, (source, 0))
            require(len(sink.packets) == 1, f'encrypted zero-denial peer rejected the request: {self.errors}')
            packet, = sink.packets
        self.connections[connection]['requests'] += 1
        witness = dict(connection=connection, transport=transport,
                       query_sha256=hashlib.sha256(wire).hexdigest(), reply_sha256=hashlib.sha256(packet).hexdigest())
        self.exchanges.append(witness)
        base.record_raw(self.args.output, 'fallback-encrypted-exchange' if self.fallback else 'encrypted-exchange',
                        value=witness)
        await send_wire(packet)


async def fallback_control(spec, peer, root, name, ident):
    with base.ExitStack() as stack:
        client = base.native.channel(stack)
        before = len(peer.queries)
        request = await base.native.send(client, name, A, ident)
        wire, source = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(client, 8192), 5)
        reply = dns.message.from_wire(wire)
        require(source == base.native.LISTEN and request.is_response(reply) and reply.rcode() == 0 and
                not reply.flags & dns.flags.AD and reply.ednsflags & dns.flags.DO and
                len(reply.answer) == 1 and not reply.authority and not reply.additional and not reply.options and
                reply.answer[0].ttl == 0 and reply.answer[0][0].address == spec['fallback']['address'] and
                len(peer.queries) == before + 1, 'encrypted zero-denial fallback readiness control differs')
        base.record_raw(root, 'fallback-client', name=name, query_hex=request.to_wire().hex(), response_hex=wire.hex())
        return dict(name=name, rcode=0, ad=False, do=True, address=reply.answer[0][0].address, ttl=0, peer_queries=1,
                    query_sha256=hashlib.sha256(request.to_wire()).hexdigest(), reply_sha256=hashlib.sha256(wire).hexdigest())


def native_settings(args, spec, anchor):
    local = dict(origin='control.test.', primary='ns.control.test.', serial=1,
                 records=[dict(name=name, type='A', value=spec['authority']['address'], ttl=60)
                          for name in ('ns.control.test.', spec['authority']['name'])])
    mode = 'tls' if args.transport == 'dot' else 'https'
    upstream = spec.get('upstream', {})
    primary = upstream.get('primary', PRIMARY)
    fallback_address = upstream.get('fallback', FALLBACK)
    port = upstream.get('primary_port', PORT)
    fallback_port = upstream.get('fallback_port', PORT)
    selected = dict(mode=mode, address=endpoint(primary, port), tls_name=spec['tls_name'],
                    ecs=True, validate=bool(args.validating), fixture_key=list(anchor))
    fallback = dict(mode=mode, address=endpoint(fallback_address, fallback_port), tls_name=spec['tls_name'], validate=False)
    if spec.get('upstream_family') == 6:
        selected['source'] = fallback['source'] = spec['peer_source']
    view = dict(clients='127.0.0.0/8', default=selected if args.position == 'default' else fallback)
    zones = [local]
    if args.position == 'conditional':
        view['rules'] = [dict(domains=[spec['zone'][:-1]], target=selected)]
    elif args.position == 'native':
        view['rules'] = [dict(domains=[spec['zone'][:-1], 'rule-control.test'], target=fallback)]
        view['forwarders'] = [dict(name='blue', target=selected)]
        zones.append(forwarding_zone(spec['zone'][:-1]))
    (args.output / 'authority.json').write_text(json.dumps(dict(generation=1, zones=zones)))
    config = dict(views=[view], limits={f'max_ecs_v{args.family}': spec['clients'][str(args.family)]['maximum'],
                                      'stale_secs': spec['stale_window'], 'stale_wait_ms': 1000})
    (args.output / 'resolver.json').write_text(json.dumps(config))
    return [str(args.daemon), '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:15354',
            '--resolver-config', 'resolver.json', '--authority-config', 'authority.json']


async def trial(args, case=default_case):
    require(os.readlink('/proc/self/ns/net') != args.parent_netns and
            [line.split(':', 1)[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'encrypted zero-denial requires a fresh loopback-only namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)
    spec = case.load_spec()
    upstream = spec.get('upstream', {})
    primary = upstream.get('primary', PRIMARY)
    fallback_address = upstream.get('fallback', FALLBACK)
    port = upstream.get('primary_port', PORT)
    fallback_port = upstream.get('fallback_port', PORT)
    anchor, common, positive, denial = generate(spec, args.kind, int(time.time()))
    if 'upstream_family' in spec:
        public = []
        for (name, kind), records in common.items():
            if kind in (dns.rdatatype.DNSKEY, dns.rdatatype.DS):
                message = dns.message.make_response(dns.message.make_query(name, kind, want_dnssec=True))
                message.answer.extend(records)
                public.append(message.to_wire().hex())
        base.record_raw(args.output, 'fixture-public', anchor_hex=anchor.hex(), records=public)
    environment = certificates(args.output)
    subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', 'cert.der', '-out', 'cert.pem'],
                   cwd=args.output, check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.output / 'cert.pem', args.output / 'leaf.key')
    context.set_alpn_protocols(['dot' if args.transport == 'dot' else 'h2'])
    peer = Peer(spec, args, common, positive, denial)
    fallback = Peer(spec, args, common, positive, denial, fallback=True)
    method = 'dot' if args.transport == 'dot' else 'doh'
    header, controls, control_snapshots = None, [], []
    async with await asyncio.start_server(getattr(peer, method), primary, port, ssl=context) as selected_server, \
               await asyncio.start_server(getattr(fallback, method), fallback_address, fallback_port, ssl=context) as fallback_server:
        physical = []
        if 'upstream_family' in spec:
            for name, server in (('selected', selected_server), ('fallback', fallback_server)):
                listener, = server.sockets
                value = dict(peer=name, address=listener.getsockname()[0], port=listener.getsockname()[1],
                             socket_family=int(listener.family), protocol=args.transport)
                physical.append(value)
                base.record_raw(args.output, 'listener-ready', **value)
        if args.role == 'original':
            baseline, command, env = base.original_settings(args, spec, common)
            inputs = json.loads((args.output / 'inputs.json').read_bytes())
            inputs['transport'] = 'tls' if args.transport == 'dot' else 'https'
            inputs['peer'] = (f'{spec["tls_name"]}:{port} ({endpoint(primary, port)})' if args.transport == 'dot' else
                              f'https://{spec["tls_name"]}:{port}/dns-query ({endpoint(primary, port)})')
            (args.output / 'inputs.json').write_text(json.dumps(inputs, indent=2) + '\n')
            env.update({key: environment[key] for key in ('SSL_CERT_FILE', 'SSL_CERT_DIR')})
            with (args.output / 'original.stderr').open('wb') as error:
                process = await asyncio.create_subprocess_exec(*command, env=env, stdin=asyncio.subprocess.PIPE,
                                                               stdout=asyncio.subprocess.PIPE, stderr=error)
                try:
                    header = await base.read_json(process.stdout)
                    base.record_raw(args.output, 'identity', value=header)
                    require(header['process'] == process.pid and header['validation'] is bool(args.validating) and
                            header['assemblies'] == baseline['provenance']['assemblies'],
                            'encrypted zero-denial original assembly or validation identity differs')
                    authority, replies, retained = await base.schedule(peer, args, process)
                    process.stdin.write(b'stop\n')
                    await process.stdin.drain()
                    require(await asyncio.wait_for(process.wait(), 5) == 0, 'original encrypted zero-denial shutdown failed')
                finally:
                    if process.returncode is None:
                        process.kill()
                        await process.wait()
                require(not (args.output / 'original.stderr').read_bytes(), 'original encrypted zero-denial emitted an error')
        else:
            command = native_settings(args, spec, anchor)
            log = args.output / 'daemon.log'
            env = dict(environment, TDNS_SYNTHETIC_CACHE_OBSERVATIONS=str(args.output / 'snapshots.jsonl'))
            with service(command, args.output, log, env) as process:
                for _ in range(300):
                    require(process.poll() is None, 'encrypted zero-denial daemon exited before readiness')
                    if 'DNS listening on 127.0.0.1:15354' in log.read_text():
                        break
                    await asyncio.sleep(.01)
                else:
                    raise ValueError('encrypted zero-denial daemon readiness timed out')
                require(Path(f'/proc/{process.pid}/exe').samefile(args.daemon), 'encrypted zero-denial executable differs')
                if args.position != 'default':
                    controls.append(await fallback_control(spec, fallback, args.output, spec['fallback']['name'], 30998))
                    if args.position == 'native':
                        controls.append(await fallback_control(spec, fallback, args.output, spec['fallback']['rule_name'], 30999))
                    await asyncio.sleep(.05)
                authority, replies, retained = await base.schedule(peer, args)
            require(process.returncode == 0, 'encrypted zero-denial daemon shutdown failed')
        await asyncio.sleep(.05)
        require(not peer.errors and not fallback.errors, f'encrypted zero-denial peer errors: {peer.errors}; {fallback.errors}')
        snapshots = ([json.loads(line) for line in (args.output / 'snapshots.jsonl').read_text().splitlines()]
                     if (args.output / 'snapshots.jsonl').exists() else [])
        control_names = {spec['fallback']['name'], spec['fallback']['rule_name']}
        control_snapshots = [row for row in snapshots if row['name'] in control_names]
        result = dict(transport=args.transport, family=args.family, validating=bool(args.validating),
                      kind=args.kind, repeat=args.repeat, process=process.pid, authority=authority,
                      replies=replies, queries=peer.queries, retained=retained,
                      snapshots=[row for row in snapshots if row['name'] not in control_names],
                      route_controls=controls, fallback_snapshots=control_snapshots,
                      fallback_queries=fallback.queries, fallback_connections=fallback.connections,
                      fallback_exchanges=fallback.exchanges,
                      connections=peer.connections, encrypted_exchanges=peer.exchanges,
                      fixture_chain_verified=True, anchor_sha256=hashlib.sha256(anchor).hexdigest(),
                      certificate_sha256=sha(args.output / 'cert.der'),
                      namespace=os.readlink('/proc/self/ns/net'), outer_namespace=args.parent_netns, interfaces=['lo'],
                      raw_capture_sha256=sha(args.output / 'raw.jsonl'),
                      loaded_assemblies=None if header is None else
                      {row['identity'].split(', ', 1)[0]: row['sha256'] for row in header['assemblies']},
                      runtime=None if header is None else header['runtime'],
                      framework=None if header is None else header['framework'])
        if 'upstream_family' in spec:
            result['physical_upstreams'] = physical
        (args.output / 'report.json').write_text(json.dumps(result, indent=2) + '\n')
    (args.output / 'peer-diagnostic.json').write_text(json.dumps(dict(queries=peer.queries, errors=peer.errors,
                                                                  fallback_errors=fallback.errors), indent=2) + '\n')


def capture(args, case=default_case):
    args.output.mkdir(parents=True, exist_ok=False)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    paths = case.source_paths(commit)
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT),
            'commit encrypted zero-denial capture sources before measuring')
    record = dict(schema=1, case=case.load_spec()['case'], schedule=case.load_spec()['schedule'],
                  role=args.role, position=args.position, source_commit=commit,
                  source_sha256={path: sha(ROOT / path) for path in paths},
                  tools=dict(dnspython=dns.__version__, cryptography=cryptography.__version__, h2=h2.__version__,
                             python=sys.version.split()[0], openssl=ssl.OPENSSL_VERSION,
                             openssl_cli=subprocess.check_output(['openssl', 'version'], text=True).strip()), results=[])
    if args.role == 'original':
        source = args.output / 'source'
        materialize_runner(commit, source)
        (source / 'Program.cs').write_text(case.runner_source((source / 'Program.cs').read_text(), args.position))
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
        record.update(runtime_source=capture_runtime_source(ROOT, commit), daemon_sha256=sha(args.daemon),
                      build=json.loads(args.build_info.read_bytes()))
        validate_runtime_source(record['build']['runtime_source'], ROOT, record['build']['source_commit'])
        require(record['build']['binary_sha256'] == record['daemon_sha256'] and
                same_runtime_source(ROOT, record['build']['source_commit'], commit) and
                record['build']['role'] == args.role, 'encrypted zero-denial build identity differs')
        if args.role == 'observer':
            expected = overlay((ROOT / POOL).read_text(), (ROOT / PROBE).read_text()).encode()
            require((args.observer_source / POOL).read_bytes() == expected, 'encrypted zero-denial observer overlay differs')
            record['overlay_sha256'] = hashlib.sha256(expected).hexdigest()
    for transport, family, validating, kind, repeat in case.profiles(case.load_spec()):
        folder = args.output / f'{transport}-v{family}-{int(validating)}-{kind}-{repeat}'
        folder.mkdir()
        command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B',
                   str(ROOT / case.WORKER) if hasattr(case, 'WORKER') else str(Path(__file__)), 'trial', '--role', args.role, '--position', args.position,
                   '--transport', transport, '--family', str(family), '--validating', str(int(validating)),
                   '--kind', kind, '--repeat', repeat, '--output', str(folder),
                   '--parent-netns', os.readlink('/proc/self/ns/net')]
        if args.role == 'original':
            command += ['--dotnet', str(args.dotnet), '--runner', str(args.output / 'bin')]
        else:
            command += ['--daemon', str(args.daemon)]
        with (folder / 'worker.log').open('wb') as log:
            subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=25)
        record['results'].append(json.loads((folder / 'report.json').read_bytes()))
        print(args.position, folder.name, 'captured', flush=True)
    require(all(sha(ROOT / path) == checksum for path, checksum in record['source_sha256'].items()) and
            subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip() == commit and
            not subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT),
            'encrypted zero-denial sources changed during capture')
    require((record['runner_sha256'] == sha(args.output / 'bin/ResolverValidation.dll')) if args.role == 'original'
            else record['daemon_sha256'] == sha(args.daemon), 'encrypted zero-denial executable changed during capture')
    (args.output / 'report.json').write_text(json.dumps(record, indent=2) + '\n')


def main(case=default_case):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='operation', required=True)
    for mode in ('capture', 'trial'):
        sub = modes.add_parser(mode)
        sub.add_argument('--role', choices=('stock', 'observer', 'original'), required=True)
        sub.add_argument('--position', choices=('default', 'conditional', 'native'), required=True)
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
            sub.add_argument('--transport', choices=('dot', 'doh'), required=True)
            sub.add_argument('--family', type=int, choices=(4, 6), required=True)
            sub.add_argument('--validating', type=int, choices=(0, 1), required=True)
            sub.add_argument('--kind', choices=('nxdomain', 'nodata'), required=True)
            sub.add_argument('--repeat', choices=('a', 'b'), required=True)
    args = parser.parse_args()
    if args.operation == 'trial':
        asyncio.run(trial(args, case))
    else:
        capture(args, case)


if __name__ == '__main__':
    main()
