"""Capture shorter-source ECS selection using real bound socket addresses."""

import argparse
import asyncio
from contextlib import AsyncExitStack, ExitStack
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
import dns.rrset
from dns.rdatatype import A, DNSKEY, DS, RRSIG, to_text
import h2

import capture_checked_ecs_routes as checked
import capture_encrypted_zero_denial as encrypted
import capture_signed_zero_denial as base
from check_bind_ipv6_forwarding import service
from checked_ecs_routes_fixture import signature_valid
from independent_dnssec import LEAF, chain, generate as generate_chain
from observe_s05_cache import POOL, PROBE, overlay, sha
from replay_daemon_dnssec import certificates
from replay_resolver_service import require
from reference_runner_files import copy_reference_file
from capture_process import collect_profiles, run_trial
from runtime_source import capture_runtime_source
from short_source_ecs_case import ROOT, load_spec, parent_for, profiles, runner_source, source_paths, workload
from zero_coexist_original import materialize_runner


PRIMARY, FALLBACK, PORT = checked.PRIMARY, checked.FALLBACK, checked.PORT


def channel(stack, family, source=None):
    client = stack.enter_context(socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_DGRAM))
    client.bind((source or ('127.0.0.31' if family == 4 else '::1'), 0))
    client.setblocking(False)
    return client


def listener(family):
    return ('127.0.0.1' if family == 4 else '::1', 15354)


def generate(spec, now):
    variants = [('narrow', '192.0.2.25', spec['ttl']), ('broad', '192.0.2.24', spec['ttl']),
                ('global', '192.0.2.99', spec['ttl'])]
    anchor, records = generate_chain(dict(name='lab.example.com', address='192.0.2.25'), now, scoped_leaves=variants)
    require(all(chain(records[label], anchor, now) == 'secure' for label, _, _ in variants),
            'short-source independent fixture chain failed')
    return anchor, records['signed'], {label: records[label][LEAF, A] for label, _, _ in variants}


class Peer(checked.Peer):
    def __init__(self, spec, args, common, variants, *, fallback=False):
        super().__init__(spec, args, common, variants['narrow'], fallback=fallback)
        self.variants, self.current = variants, 0

    def leaf_records(self, step, name):
        if self.args.position == 'legacy':
            return (dns.rrset.from_text(name, self.spec['ttl'], 'IN', 'A', step['peer_answer']),)
        variant = 'narrow' if self.current == 0 else 'broad' if self.current == 1 and self.args.kind == 'upper' else 'global'
        return self.variants[variant]

    async def receive(self, wire, source, send_wire, transport):
        query = dns.message.from_wire(wire)
        question, = query.question
        require(source == '127.0.0.1' and query.flags & dns.flags.RD, 'short-source peer source or RD differs')
        reply = dns.message.make_response(query, recursion_available=True)
        subnet = [option for option in query.options if option.otype == dns.edns.ECS]
        if self.fallback:
            require(question.name.to_text() in (self.spec['fallback']['name'], self.spec['fallback']['rule_name']) and
                    question.rdtype == A and not query.options, 'short-source fallback received a workload request')
            reply.answer.append(dns.rrset.from_text(question.name, 0, 'IN', 'A', self.spec['fallback']['address']))
        else:
            do = bool(query.ednsflags & dns.flags.DO)
            require(bool(query.flags & dns.flags.CD) is bool(self.args.validating) and
                    do is (bool(self.args.validating) or self.args.role != 'original'),
                    'short-source peer validation flags differ')
            options = []
            if question.rdtype == A:
                step = self.spec['steps'][self.current]
                require(question.name.to_text() == self.spec['name'] and len(subnet) == 1 and
                        subnet[0].address == step['address'] and subnet[0].srclen == step['source'] and
                        subnet[0].scopelen == 0, 'short-source upstream question or ECS differs')
                reply.answer.extend(self.leaf_records(step, question.name))
                options = [dns.edns.ECSOption(subnet[0].address, subnet[0].srclen, step['peer_scope'])]
            else:
                require(not subnet and question.rdtype in (DNSKEY, DS), 'short-source ECS leaked into a trust query')
                reply.answer.extend(self.common[question.name, question.rdtype])
            reply.use_edns(payload=1232, ednsflags=dns.flags.DO if do else 0, options=options)
        response = reply.to_wire()
        row = dict(name=question.name.to_text(), type=to_text(question.rdtype), source=source,
                   rd=True, cd=bool(query.flags & dns.flags.CD), do=bool(query.ednsflags & dns.flags.DO),
                   ecs=None if not subnet else dict(address=subnet[0].address, source=subnet[0].srclen, scope=subnet[0].scopelen),
                   options=[dict(code=int(option.otype), data=option.to_wire().hex()) for option in query.options],
                   query_sha256=hashlib.sha256(wire).hexdigest(), reply_sha256=hashlib.sha256(response).hexdigest())
        self.queries.append(row)
        connection = None if transport == 'udp' else encrypted.CONNECTION.get()
        base.record_raw(self.args.output, 'fallback-exchange' if self.fallback else 'peer-exchange',
                        connection=connection, query_hex=wire.hex(), response_hex=response.hex())
        if connection is not None:
            self.connections[connection]['requests'] += 1
            self.exchanges.append(dict(connection=connection, transport='tcp' if self.args.transport == 'tcp' else transport,
                                       query_sha256=row['query_sha256'], reply_sha256=row['reply_sha256']))
        await send_wire(response)


async def receive(client, query, family):
    wire, source = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(client, 8192), 5)
    reply = dns.message.from_wire(wire)
    require(source[:2] == listener(family) and query.is_response(reply), 'short-source client reply correlation differs')
    return reply, wire


async def control(peer, family, name, ident, authority=False, source=None):
    with ExitStack() as stack:
        client = channel(stack, family, source)
        query = dns.message.make_query(name, A, payload=1232, want_dnssec=not authority)
        query.id = ident
        before = len(peer.queries)
        await asyncio.get_running_loop().sock_sendto(client, query.to_wire(), listener(family))
        reply, wire = await receive(client, query, family)
        expected = peer.spec['authority' if authority else 'fallback']['address']
        require(reply.rcode() == 0 and bool(reply.flags & dns.flags.AA) is authority and not reply.flags & dns.flags.AD and
                len(reply.answer) == 1 and reply.answer[0][0].address == expected and not reply.options and
                not reply.authority and not reply.additional and reply.answer[0].ttl == (60 if authority else 0) and
                len(peer.queries) == before + (0 if authority else 1), 'short-source live route/authority control differs')
        base.record_raw(peer.args.output, 'authority-client' if authority else 'fallback-client', name=name,
                        query_hex=query.to_wire().hex(), response_hex=wire.hex(),
                        **({'client_source': client.getsockname()[0]} if source is not None else {}))
        result = dict(name=name, rcode=0, aa=authority, ad=False, do=bool(reply.ednsflags & dns.flags.DO), address=expected,
                    ttl=reply.answer[0].ttl, peer_queries=0 if authority else 1,
                    query_sha256=hashlib.sha256(query.to_wire()).hexdigest(), reply_sha256=hashlib.sha256(wire).hexdigest())
        if source is not None:
            result['client_source'] = client.getsockname()[0]
        return result


def reply_row(peer, args, step, query, reply, wire):
    spec = peer.spec
    require(reply.rcode() == 0 and not reply.authority and not reply.additional,
            'short-source client response shape differs')
    subnets = [option for option in reply.options if option.otype == dns.edns.ECS]
    require(len(subnets) == 1 and all(option.otype in (dns.edns.ECS, dns.edns.EDE) for option in reply.options),
            'short-source client scope or diagnostic option differs')
    subnet, = subnets
    diagnostics = [dict(code=int.from_bytes(option.to_wire()[:2], 'big'), text=option.to_wire()[2:].decode())
                   for option in reply.options if option.otype == dns.edns.EDE]
    answers = []
    for rrset in reply.answer:
        require(len(rrset) == 1 and rrset.name.to_text() == spec['name'], 'short-source answer owner or count differs')
        row = dict(name=rrset.name.to_text(), type=to_text(rrset.rdtype), ttl=rrset.ttl)
        if rrset.rdtype == A:
            row['address'] = rrset[0].address
        else:
            require(rrset.rdtype == RRSIG, 'short-source unexpected answer type')
            data, = [value for value in reply.answer if value.rdtype == rrset[0].type_covered]
            require(signature_valid((data, rrset), peer.common), 'short-source client signature failed independent verification')
            row.update(covered=to_text(rrset[0].type_covered), algorithm=rrset[0].algorithm, independently_valid=True)
        answers.append(row)
    base.record_raw(args.output, 'client-exchange', phase=step['id'], source=step['client_bind'],
                    query_hex=query.to_wire().hex(), response_hex=wire.hex())
    result = dict(phase=step['id'], id=query.id, source=step['client_bind'], rcode=reply.rcode(),
                ad=bool(reply.flags & dns.flags.AD), cd=bool(reply.flags & dns.flags.CD),
                do=bool(reply.ednsflags & dns.flags.DO), answers=answers,
                ecs=dict(address=subnet.address, source=subnet.srclen, scope=subnet.scopelen),
                peer_queries=len(peer.queries), query_sha256=hashlib.sha256(query.to_wire()).hexdigest(),
                reply_sha256=hashlib.sha256(wire).hexdigest())
    if diagnostics:
        result['ede'] = diagnostics
    return result


async def schedule(peer, args, process=None):
    spec, replies, retained = peer.spec, [], []
    authority = await control(peer, args.family, spec['authority']['name'], 29999, authority=True)
    _, parent = parent_for(load_spec(), args.family, args.kind)
    for index, step in enumerate(spec['steps']):
        peer.current = index
        query = dns.message.make_query(spec['name'], A, payload=spec['udp_limit'], want_dnssec=args.position != 'legacy',
                                       options=[dns.edns.ECSOption(step['address'], step['source'])])
        query.id = spec['first_id'] + index
        if args.position == 'legacy':
            require(query.to_wire() == bytes.fromhex(parent['trial']['rows'][index]['query_hex']),
                    'short-source legacy query differs from frozen parent')
        with ExitStack() as stack:
            client = channel(stack, args.family, step['client_bind'])
            await asyncio.get_running_loop().sock_sendto(client, query.to_wire(), listener(args.family))
            reply, wire = await receive(client, query, args.family)
        await asyncio.sleep(spec['observation_ms'] / 1000)
        replies.append(reply_row(peer, args, step, query, reply, wire))
        if process is not None:
            retained.append(await base.snapshot(process, args.output))
    return authority, replies, retained


def native_settings(args, spec, anchor):
    command = checked.native_settings(args, spec, anchor)
    command[command.index('--dns-listen') + 1] = '127.0.0.1:15354' if args.family == 4 else '[::1]:15354'
    path = args.output / 'resolver.json'
    config = json.loads(path.read_bytes())
    config['views'][0]['clients'] = '0.0.0.0/0' if args.family == 4 else '::/0'
    def settings(value):
        if isinstance(value, dict):
            if 'fixture_key' in value:
                value['validate'] = bool(args.validating)
            for child in value.values():
                settings(child)
        elif isinstance(value, list):
            for child in value:
                settings(child)
    settings(config)
    path.write_text(json.dumps(config))
    return command


async def trial(args, case):
    require(os.readlink('/proc/self/ns/net') != args.parent_netns and
            [row.split(':', 1)[0].strip() for row in Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'short-source capture requires a fresh loopback-only namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)
    spec = case.workload(case.load_spec(), args.family, args.kind, args.position == 'legacy')
    primary = spec.get('upstream', {}).get('primary', PRIMARY)
    fallback_address = spec.get('upstream', {}).get('fallback', FALLBACK)
    primary_port = spec.get('upstream', {}).get('primary_port', PORT)
    fallback_port = spec.get('upstream', {}).get('fallback_port', PORT)
    addresses = {step['client_bind'] for step in spec['steps']}
    addresses.update(address for address in (primary, fallback_address)
                     if ipaddress.ip_address(address).version == 6 and address != '::1')
    for address in addresses:
        family = ipaddress.ip_address(address).version
        subprocess.run(['ip', '-4' if family == 4 else '-6', 'address', 'add',
                        address + ('/32' if family == 4 else '/128'), 'dev', 'lo'], check=True, capture_output=True)
    anchor, common, variants = case.generate(spec, int(time.time()))
    public = []
    for (name, kind), records in common.items():
        if kind in (DNSKEY, DS):
            query = dns.message.make_query(name, kind, want_dnssec=True)
            reply = dns.message.make_response(query, recursion_available=True)
            reply.answer.extend(records)
            public.append(reply.to_wire().hex())
    base.record_raw(args.output, 'fixture-public', anchor_hex=anchor.hex(), records=public)
    env, context, certificate = dict(os.environ), None, None
    if args.transport in ('dot', 'doh'):
        env = certificates(args.output)
        subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', 'cert.der', '-out', 'cert.pem'],
                       cwd=args.output, check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(args.output / 'cert.pem', args.output / 'leaf.key')
        context.set_alpn_protocols(['dot' if args.transport == 'dot' else 'h2'])
        certificate = sha(args.output / 'cert.der')
    peer, fallback = (case.Peer(spec, args, common, variants, fallback=value) for value in (False, True))
    controls, header = [], None
    async with AsyncExitStack() as servers:
        for address, port, instance in ((primary, primary_port, peer), (fallback_address, fallback_port, fallback)):
            if args.transport == 'udp':
                transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(lambda: instance,
                                                                                       local_addr=(address, port))
                servers.callback(transport.close)
                bound = transport.get_extra_info('sockname')
                socket_family = transport.get_extra_info('socket').family
            else:
                server = await asyncio.start_server(getattr(instance, args.transport), address, port, ssl=context)
                await servers.enter_async_context(server)
                bound = server.sockets[0].getsockname()
                socket_family = server.sockets[0].family
            if 'upstream' in spec:
                base.record_raw(args.output, 'listener-ready', peer='selected' if instance is peer else 'fallback',
                                address=bound[0], port=bound[1], socket_family=int(socket_family), protocol=args.transport)
        if args.role == 'original':
            adapted = spec | dict(names={args.kind: spec['name']})
            settings = getattr(case, 'original_settings', base.original_settings)
            baseline, command, original_env = settings(args, adapted, common, copy_function=copy_reference_file)
            inputs = json.loads((args.output / 'inputs.json').read_bytes())
            endpoint = f'[{primary}]:{primary_port}' if ipaddress.ip_address(primary).version == 6 else f'{primary}:{primary_port}'
            inputs.update(transport=dict(udp='udp', tcp='tcp', dot='tls', doh='https')[args.transport],
                          peer=(f'https://{spec["tls_name"]}:{PORT}/dns-query ({endpoint})' if args.transport == 'doh'
                                else f'{spec["tls_name"]}:{PORT} ({endpoint})' if args.transport == 'dot'
                                else endpoint))
            (args.output / 'inputs.json').write_text(json.dumps(inputs, indent=2) + '\n')
            original_env.update({key: env[key] for key in ('SSL_CERT_FILE', 'SSL_CERT_DIR') if key in env})
            with (args.output / 'original.stderr').open('wb') as error:
                process = await asyncio.create_subprocess_exec(*command, env=original_env, stdin=asyncio.subprocess.PIPE,
                                                               stdout=asyncio.subprocess.PIPE, stderr=error)
                try:
                    header = await base.read_json(process.stdout)
                    base.record_raw(args.output, 'identity', value=header)
                    require(header['process'] == process.pid and header['validation'] is bool(args.validating) and
                            header['assemblies'] == baseline['provenance']['assemblies'],
                            'short-source original loaded identity or validation differs')
                    authority, replies, retained = await case.schedule(peer, args, process)
                    process.stdin.write(b'stop\n')
                    await process.stdin.drain()
                    require(await asyncio.wait_for(process.wait(), 5) == 0, 'short-source original shutdown failed')
                finally:
                    if process.returncode is None:
                        process.kill()
                        await process.wait()
            require(not (args.output / 'original.stderr').read_bytes(), 'short-source original emitted diagnostics')
        else:
            log = args.output / 'daemon.log'
            env['TDNS_SYNTHETIC_CACHE_OBSERVATIONS'] = str(args.output / 'snapshots.jsonl')
            with service(case.native_settings(args, spec, anchor), args.output, log, env) as process:
                for _ in range(300):
                    require(process.poll() is None, 'short-source daemon exited before readiness')
                    if 'DNS listening on ' in log.read_text():
                        break
                    await asyncio.sleep(.01)
                else:
                    raise ValueError('short-source daemon readiness timed out')
                require(Path(f'/proc/{process.pid}/exe').samefile(args.daemon), 'short-source native executable differs')
                if hasattr(case, 'native_controls'):
                    controls = await case.native_controls(fallback, args, spec)
                elif args.position != 'default':
                    controls.append(await control(fallback, args.family, spec['fallback']['name'], 30998))
                    if args.position == 'native':
                        controls.append(await control(fallback, args.family, spec['fallback']['rule_name'], 30999))
                authority, replies, retained = await case.schedule(peer, args)
            require(process.returncode == 0, 'short-source native shutdown failed')
        await asyncio.sleep(.05)
        require(not peer.errors and not fallback.errors and not peer.tasks and not fallback.tasks,
                f'short-source peer failed: {peer.errors}; {fallback.errors}')
        snapshots = ([json.loads(line) for line in (args.output / 'snapshots.jsonl').read_text().splitlines()]
                     if (args.output / 'snapshots.jsonl').exists() else [])
        control_names = {spec['fallback']['name'], spec['fallback']['rule_name']}
        record = dict(transport=args.transport, family=args.family, validating=bool(args.validating), kind=args.kind,
                      repeat=args.repeat, process=process.pid, authority=authority, replies=replies, queries=peer.queries,
                      retained=retained, snapshots=[row for row in snapshots if row['name'] not in control_names],
                      route_controls=controls, fallback_queries=fallback.queries, fallback_connections=fallback.connections,
                      fallback_exchanges=fallback.exchanges,
                      fallback_snapshots=[row for row in snapshots if row['name'] in control_names],
                      connections=peer.connections, encrypted_exchanges=peer.exchanges, fixture_chain_verified=True,
                      anchor_sha256=hashlib.sha256(anchor).hexdigest(), certificate_sha256=certificate,
                      namespace=os.readlink('/proc/self/ns/net'), outer_namespace=args.parent_netns, interfaces=['lo'],
                      raw_capture_sha256=sha(args.output / 'raw.jsonl'), loaded_assemblies=None if header is None else
                      {row['identity'].split(', ', 1)[0]: row['sha256'] for row in header['assemblies']},
                      runtime=None if header is None else header['runtime'],
                      framework=None if header is None else header['framework'])
        (args.output / 'report.json').write_text(json.dumps(record, indent=2) + '\n')


def capture(args, case):
    args.output.mkdir(parents=True, exist_ok=False)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    paths = case.source_paths(commit)
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT),
            'commit short-source capture inputs before measuring')
    spec = case.load_spec()
    require(case.worker.relative_to(ROOT).as_posix() in paths, 'capture worker is absent from the source binding')
    record = dict(schema=1, case=spec['case'], schedule=spec['schedule'], role=args.role,
                  position=args.position, source_commit=commit, source_sha256={path: sha(ROOT / path) for path in paths},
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
        require(args.position != 'legacy', 'short-source legacy profiles are original-only')
        record.update(runtime_source=capture_runtime_source(ROOT, commit), daemon_sha256=sha(args.daemon),
                      build=json.loads(args.build_info.read_bytes()))
        require(record['build']['binary_sha256'] == record['daemon_sha256'] and
                record['build']['runtime_source'] == record['runtime_source'] and record['build']['role'] == args.role,
                'short-source native build identity differs')
        if args.role == 'observer':
            expected = overlay((ROOT / POOL).read_text(), (ROOT / PROBE).read_text()).encode()
            require((args.observer_source / POOL).read_bytes() == expected, 'short-source cache observer overlay differs')
            record['overlay_sha256'] = hashlib.sha256(expected).hexdigest()
    def capture_profile(profile):
        transport, family, validating, kind, repeat = profile
        folder = args.output / f'{transport}-v{family}-{int(validating)}-{kind}-{repeat}'
        folder.mkdir()
        command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B', str(case.worker),
                   'trial', '--role', args.role, '--position', args.position, '--transport', transport,
                   '--family', str(family), '--validating', str(int(validating)), '--kind', kind, '--repeat', repeat,
                   '--output', str(folder), '--parent-netns', os.readlink('/proc/self/ns/net')]
        command += (['--dotnet', str(args.dotnet), '--runner', str(args.output / 'bin')] if args.role == 'original'
                    else ['--daemon', str(args.daemon)])
        run_trial(command, cwd=ROOT, log=folder / 'worker.log')
        print(args.position, folder.name, 'captured', flush=True)
        return json.loads((folder / 'report.json').read_bytes())
    workers = spec.get('capture_workers', 1)
    record['results'] = collect_profiles(case.profiles(spec, args.position), capture_profile, workers)
    if workers != 1:
        record['capture_execution'] = dict(configured_workers=workers, result_order='declared profiles')
    require(all(sha(ROOT / path) == checksum for path, checksum in record['source_sha256'].items()) and
            subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip() == commit and
            not subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT),
            'short-source capture sources changed during measurement')
    require((record['runner_sha256'] == sha(args.output / 'bin/ResolverValidation.dll')) if args.role == 'original' else
            record['daemon_sha256'] == sha(args.daemon), 'short-source executable changed during capture')
    (args.output / 'report.json').write_text(json.dumps(record, indent=2) + '\n')


class Live:
    load_spec = staticmethod(load_spec)
    workload = staticmethod(workload)
    source_paths = staticmethod(source_paths)
    profiles = staticmethod(profiles)
    runner_source = staticmethod(runner_source)
    generate = staticmethod(generate)
    native_settings = staticmethod(native_settings)
    schedule = staticmethod(schedule)
    Peer = Peer
    worker = Path(__file__).resolve()


def main(case):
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
            sub.add_argument('--validating', type=int, choices=(0, 1), required=True)
            sub.add_argument('--kind', choices=case.load_spec()['kinds'], required=True)
            sub.add_argument('--repeat', choices=('a', 'b'), required=True)
    args = parser.parse_args()
    if args.operation == 'trial':
        asyncio.run(trial(args, case))
    else:
        capture(args, case)


if __name__ == '__main__':
    main(Live)
