"""Capture positive algorithm interoperability with independent fixture verification."""

import argparse
import asyncio
from contextlib import AsyncExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys

import cryptography
import dns
import dns.edns
import dns.flags
import dns.message
from dns.rdatatype import A, DNSKEY, DS, RRSIG, to_text

from independent_positive_dnssec import MtlVerifier, verify_fixture
from observe_s05_cache import POOL, PROBE, overlay
from pinned_pq_positive_case import ROOT, INPUT, load_spec, profiles, runner_source, source_paths
from reference_runner_files import copy_reference_file
from replay_resolver_service import require
from runtime_source import capture_runtime_source, same_runtime_source, validate_runtime_source
from zero_coexist_original import materialize_runner


BACKEND, RELAY, LISTEN = ('127.0.0.12', 8854), ('127.0.0.11', 53011), ('127.0.0.1', 15354)
OBSERVER = 'tools/reference/signed_zero_denial_original.cs'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def raw(folder, event, **fields):
    with (folder / 'raw.jsonl').open('a') as output:
        output.write(json.dumps(dict(event=event, **fields)) + '\n')


async def tcp(endpoint, wire):
    reader, writer = await asyncio.wait_for(asyncio.open_connection(*endpoint), 5)
    try:
        writer.write(len(wire).to_bytes(2, 'big') + wire)
        await writer.drain()
        size = int.from_bytes(await asyncio.wait_for(reader.readexactly(2), 5), 'big')
        return await asyncio.wait_for(reader.readexactly(size), 5)
    finally:
        writer.close()
        await writer.wait_closed()


class Relay(asyncio.DatagramProtocol):
    def __init__(self, folder):
        self.folder, self.rows, self.tasks, self.errors = folder, [], set(), []

    def connection_made(self, transport):
        self.transport = transport

    async def exchange(self, wire, source, transport):
        if transport == 'tcp':
            reply = await tcp(BACKEND, wire)
        else:
            future = asyncio.get_running_loop().create_future()
            class Reply(asyncio.DatagramProtocol):
                def datagram_received(self, packet, endpoint):
                    if not future.done():
                        future.set_result((packet, endpoint))
            channel, _ = await asyncio.get_running_loop().create_datagram_endpoint(Reply, remote_addr=BACKEND)
            try:
                channel.sendto(wire)
                reply, endpoint = await asyncio.wait_for(future, 5)
                require(endpoint == BACKEND, 'positive relay UDP peer identity differs')
            finally:
                channel.close()
        query, response = dns.message.from_wire(wire), dns.message.from_wire(reply)
        require(query.is_response(response) and source == '127.0.0.1', 'positive relay correlation or source differs')
        question, = query.question
        row = dict(name=question.name.to_text(), type=to_text(question.rdtype), transport=transport, source=source,
                   rd=bool(query.flags & dns.flags.RD), cd=bool(query.flags & dns.flags.CD), do=bool(query.ednsflags & dns.flags.DO),
                   query_sha256=hashlib.sha256(wire).hexdigest(), reply_sha256=hashlib.sha256(reply).hexdigest(),
                   truncated=bool(response.flags & dns.flags.TC), bytes=len(reply))
        self.rows.append(row)
        raw(self.folder, 'peer-exchange', query_hex=wire.hex(), response_hex=reply.hex(), **row)
        return reply

    def datagram_received(self, wire, source):
        async def answer():
            try:
                self.transport.sendto(await self.exchange(wire, source[0], 'udp'), source)
            except Exception as error:
                self.errors.append(repr(error))
        task = asyncio.create_task(answer())
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def stream(self, reader, writer):
        task = asyncio.current_task()
        self.tasks.add(task)
        try:
            while True:
                try:
                    prefix = await reader.readexactly(2)
                except asyncio.IncompleteReadError as error:
                    require(not error.partial, 'positive relay short TCP prefix')
                    break
                except ConnectionResetError:
                    break
                wire = await reader.readexactly(int.from_bytes(prefix, 'big'))
                reply = await self.exchange(wire, writer.get_extra_info('peername')[0], 'tcp')
                writer.write(len(reply).to_bytes(2, 'big') + reply)
                await writer.drain()
        except Exception as error:
            self.errors.append(repr(error))
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionResetError:
                pass
            self.tasks.discard(task)


def observed(query, reply_wire, phase, relay):
    reply = dns.message.from_wire(reply_wire)
    require(query.is_response(reply), 'positive client reply correlation differs')
    signatures = [dict(type_covered=value.type_covered, algorithm=value.algorithm)
                  for records in reply.answer if records.rdtype == RRSIG for value in records]
    return dict(id=query.id, phase=phase, rcode=reply.rcode(), ad=bool(reply.flags & dns.flags.AD),
                cd=bool(reply.flags & dns.flags.CD), dnssec_ok=bool(reply.ednsflags & dns.flags.DO),
                truncated=bool(reply.flags & dns.flags.TC), answers=[records.rdtype for records in reply.answer],
                addresses=[value.address for records in reply.answer if records.rdtype == A for value in records],
                signatures=signatures, ede=[dict(code=int(option.code), text=option.text or '')
                    for option in reply.options if option.otype == dns.edns.EDE], peer_queries=len(relay.rows),
                query_sha256=hashlib.sha256(query.to_wire()).hexdigest(), reply_sha256=hashlib.sha256(reply_wire).hexdigest(),
                bytes=len(reply_wire))


async def json_line(reader):
    line = await asyncio.wait_for(reader.readline(), 5)
    require(bool(line), 'positive original JSON observation missing')
    return json.loads(line)


async def terminate(process):
    if process.returncode is None:
        process.terminate()
        try:
            await asyncio.wait_for(process.wait(), 5)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()


async def trial(args):
    folder, spec = args.output, load_spec()
    require(os.readlink('/proc/self/ns/net') != args.parent_netns and
            [line.split(':', 1)[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'positive algorithm capture requires a fresh loopback-only namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)
    peer_dir = folder / 'peer'
    peer_dir.mkdir()
    with (folder / 'peer.jsonl').open('wb') as trace, (folder / 'peer.stderr').open('wb') as error:
        peer = await asyncio.create_subprocess_exec(str(args.peer), args.parent_netns, '--daemon-peer', 'validation',
            args.scenario, str(peer_dir), stdout=trace, stderr=error)
        try:
            for _ in range(500):
                require(peer.returncode is None, 'positive fixture peer exited before readiness')
                if (peer_dir / 'key').exists():
                    break
                await asyncio.sleep(.01)
            else:
                raise ValueError('positive fixture peer readiness timed out')
            require(Path(f'/proc/{peer.pid}/exe').samefile(args.peer), 'positive fixture executable differs')
            root_key = (peer_dir / 'key').read_bytes()
            require(sha(args.ldns_library) == spec['ldns_library_sha256'], 'positive independent LDNS library differs')
            independent = MtlVerifier(args.ldns_library)
            messages = []
            questions = [(spec['name'], A)] + [(name, DNSKEY) for name in ('.', 'com.', 'example.com.', spec['name'])] + [
                (name, DS) for name in ('com.', 'example.com.', spec['name'])]
            for index, (name, kind) in enumerate(questions):
                query = dns.message.make_query(name, kind, want_dnssec=True, payload=1232)
                query.id = 30000 + index
                reply_wire = await tcp(BACKEND, query.to_wire())
                reply = dns.message.from_wire(reply_wire)
                require(query.is_response(reply) and reply.rcode() == 0 and not reply.flags & dns.flags.TC,
                        'positive independent fixture control failed')
                messages.append(reply)
                raw(folder, 'fixture-control', query_hex=query.to_wire().hex(), response_hex=reply_wire.hex())
            verified = verify_fixture(messages, root_key, independent)
            relay = Relay(folder)
            retained, header = [], None
            async with AsyncExitStack() as stack:
                transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(lambda: relay, local_addr=RELAY)
                stack.callback(transport.close)
                await stack.enter_async_context(await asyncio.start_server(relay.stream, *RELAY))
                if args.role == 'original':
                    binary = folder / 'bin'
                    shutil.copytree(args.runner, binary, copy_function=copy_reference_file)
                    shutil.copy2(peer_dir / 'root-anchors.xml', binary / 'root-anchors.xml')
                    baseline = json.loads((ROOT / spec['parent_reference']).read_bytes())
                    inputs = dict(name=spec['name'][:-1], zone='', case=spec['case'], signed_scope_view=0,
                        peer=f'{RELAY[0]}:{RELAY[1]}', observation_ms=spec['observation_ms'], first_id=spec['first_id'],
                        udp_limit=spec['udp_limit'], bouncy_castle_sha256=next(row['sha256'] for row in baseline['provenance']['assemblies']
                            if row['identity'].startswith('BouncyCastle.Cryptography, ')),
                        trials=[dict(scenario=args.scenario, validation=True)], queries=spec['queries'])
                    (folder / 'inputs.json').write_text(json.dumps(inputs, indent=2) + '\n')
                    (folder / 'config').mkdir()
                    command = [str(args.dotnet), str(binary / 'ResolverValidation.dll'), args.parent_netns,
                        str(ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'), str(ROOT / 'evidence/s04/core-wire-reference.json'),
                        str(folder / 'inputs.json'), '0', str(folder / 'config'), str(folder / 'unused-trace')]
                    env = dict(os.environ, DOTNET_ROOT=str(args.dotnet.parent), DOTNET_CLI_HOME=str(folder / 'cli'),
                               DOTNET_NOLOGO='1', DOTNET_CLI_TELEMETRY_OPTOUT='1')
                else:
                    (folder / 'resolver.json').write_text(json.dumps(dict(views=[dict(clients='127.0.0.0/8', default=dict(
                        mode='udp', address=f'{RELAY[0]}:{RELAY[1]}', validate=True, fixture_key=list(root_key)))])))
                    local = dict(origin='control.test.', primary='ns.control.test.', serial=1, records=[
                        dict(name=spec['control_name'], type='A', value=spec['control_address'], ttl=60)])
                    (folder / 'authority.json').write_text(json.dumps(dict(generation=1, zones=[local])))
                    command = [str(args.daemon), '--admin-listen', '127.0.0.1:0', '--dns-listen', f'{LISTEN[0]}:{LISTEN[1]}',
                               '--resolver-config', 'resolver.json', '--authority-config', 'authority.json']
                    env = dict(os.environ, TDNS_SYNTHETIC_CACHE_OBSERVATIONS=str(folder / 'snapshots.jsonl'))
                with (folder / 'server.stdout').open('wb') as output, (folder / 'server.stderr').open('wb') as error:
                    process = await asyncio.create_subprocess_exec(*command, cwd=folder, env=env,
                        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE if args.role == 'original' else output, stderr=error)
                    try:
                        if args.role == 'original':
                            header = await json_line(process.stdout)
                            require(header['process'] == process.pid and header['validation'] is True and
                                    header['assemblies'] == baseline['provenance']['assemblies'], 'positive original loaded identity differs')
                            raw(folder, 'identity', value=header)
                        else:
                            for _ in range(500):
                                require(process.returncode is None, 'positive native server exited before readiness')
                                if 'DNS listening on ' in (folder / 'server.stdout').read_text():
                                    break
                                await asyncio.sleep(.01)
                            else:
                                raise ValueError('positive native readiness timed out')
                            require(Path(f'/proc/{process.pid}/exe').samefile(args.daemon), 'positive native executable differs')
                        control = dns.message.make_query(spec['control_name'], A, payload=spec['udp_limit'])
                        control.id = 29999
                        wire = await tcp(LISTEN, control.to_wire())
                        response = dns.message.from_wire(wire)
                        require(control.is_response(response) and response.flags & dns.flags.AA and not response.flags & dns.flags.AD and
                                response.answer[0][0].address == spec['control_address'] and not relay.rows,
                                'positive same-process authority control failed')
                        raw(folder, 'authority-control', query_hex=control.to_wire().hex(), response_hex=wire.hex())
                        authority = dict(name=spec['control_name'], address=response.answer[0][0].address, aa=True,
                            ad=False, ttl=response.answer[0].ttl, peer_queries=0,
                            query_sha256=hashlib.sha256(control.to_wire()).hexdigest(), reply_sha256=hashlib.sha256(wire).hexdigest())
                        replies = []
                        for index, step in enumerate(spec['queries']):
                            query = dns.message.make_query(spec['name'], A, want_dnssec=True, payload=spec['udp_limit'])
                            query.id = spec['first_id'] + index
                            if step['cd']:
                                query.flags |= dns.flags.CD
                            wire = await tcp(LISTEN, query.to_wire())
                            await asyncio.sleep(spec['observation_ms'] / 1000)
                            replies.append(observed(query, wire, step['phase'], relay))
                            raw(folder, 'client-exchange', phase=step['phase'], query_hex=query.to_wire().hex(), response_hex=wire.hex())
                            if args.role == 'original':
                                process.stdin.write(b'snapshot\n')
                                await process.stdin.drain()
                                retained.append(await json_line(process.stdout))
                                raw(folder, 'cache-snapshot', value=retained[-1])
                        if args.role == 'original':
                            process.stdin.write(b'stop\n')
                            await process.stdin.drain()
                        else:
                            process.send_signal(signal.SIGINT)
                        require(await asyncio.wait_for(process.wait(), 5) == 0, 'positive server shutdown failed')
                    finally:
                        await terminate(process)
                await asyncio.sleep(.05)
            require(not relay.errors and not relay.tasks and not (folder / 'server.stderr').read_bytes(),
                    f'positive server or relay emitted diagnostics: {relay.errors}')
            snapshots = folder / 'snapshots.jsonl'
            record = dict(scenario=args.scenario, repeat=args.repeat, process=process.pid, peer_process=peer.pid,
                namespace=os.readlink('/proc/self/ns/net'), outer_namespace=args.parent_netns, interfaces=['lo'],
                authority=authority, replies=replies, queries=relay.rows, retained=retained,
                snapshots=[json.loads(line) for line in snapshots.read_text().splitlines()] if snapshots.exists() else [],
                fixture_verified=verified, root_key_sha256=hashlib.sha256(root_key).hexdigest(),
                raw_capture_sha256=sha(folder / 'raw.jsonl'), ldns_version=independent.version, original_identity=header)
            (folder / 'report.json').write_text(json.dumps(record, separators=(',', ':')) + '\n')
        finally:
            await terminate(peer)
    require(not (folder / 'peer.stderr').read_bytes(), 'positive fixture peer emitted diagnostics')


def capture(args):
    args.output.mkdir(parents=True, exist_ok=False)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    paths = source_paths(commit)
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT), 'commit positive capture inputs before measuring')
    build = json.loads(args.peer_build.read_bytes())
    require(build['exit_code'] == 0 and build['binary_sha256'] == sha(args.peer) and build['features'] == ['validation'] and
            build['probe_tree'] == subprocess.check_output(['git', 'rev-parse', f'{commit}:tools/resolver-spike'], cwd=ROOT, text=True).strip(),
            'positive fixture peer build identity differs')
    record = dict(schema=1, case=load_spec()['case'], schedule=load_spec()['schedule'], role=args.role, source_commit=commit,
        source_sha256={path: sha(ROOT / path) for path in paths}, peer_build=build,
        tools=dict(python=sys.version.split()[0], dnspython=dns.__version__, cryptography=cryptography.__version__), results=[])
    if args.role == 'original':
        source = args.output / 'source'
        materialize_runner(commit, source)
        (source / 'Program.cs').write_text(runner_source((source / 'Program.cs').read_text()))
        (source / 'ResolverSignedEcsScopes.cs').write_bytes((ROOT / OBSERVER).read_bytes())
        env = dict(os.environ, DOTNET_ROOT=str(args.dotnet.parent), DOTNET_CLI_HOME=str(args.output / 'cli'), DOTNET_NOLOGO='1')
        with (args.output / 'build.log').open('wb') as output:
            subprocess.run([str(args.dotnet), 'build', str(source / 'ResolverValidation.csproj'), '-c', 'Release',
                '-p:RestoreLockedMode=true', '-p:Deterministic=true', '-p:EnableSourceLink=false',
                '-p:ReferenceBin=' + str(args.reference_bin), '-o', str(args.output / 'bin')], cwd=ROOT,
                env=env, stdout=output, stderr=subprocess.STDOUT, check=True, timeout=180)
        record.update(runner_overlay_sha256=sha(source / 'Program.cs'), observer_sha256=sha(source / 'ResolverSignedEcsScopes.cs'),
                      runner_sha256=sha(args.output / 'bin/ResolverValidation.dll'), sdk=subprocess.check_output([str(args.dotnet), '--version'], env=env, text=True).strip())
    else:
        record.update(daemon_sha256=sha(args.daemon), runtime_source=capture_runtime_source(ROOT, commit),
                      build=json.loads(args.build_info.read_bytes()))
        validate_runtime_source(record['build']['runtime_source'], ROOT, record['build']['source_commit'])
        require(record['build']['binary_sha256'] == record['daemon_sha256'] and
                same_runtime_source(ROOT, record['build']['source_commit'], commit) and
                record['build']['role'] == args.role,
                'positive native build identity differs')
        if args.role == 'observer':
            expected = overlay((ROOT / POOL).read_text(), (ROOT / PROBE).read_text()).encode()
            require((args.observer_source / POOL).read_bytes() == expected, 'positive cache observer overlay differs')
            record['overlay_sha256'] = hashlib.sha256(expected).hexdigest()
    for scenario, repeat in profiles(load_spec()):
        folder = args.output / f'{scenario}-{repeat}'
        folder.mkdir()
        command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B', str(Path(__file__).resolve()),
            'trial', '--role', args.role, '--scenario', scenario, '--repeat', repeat, '--output', str(folder), '--peer', str(args.peer),
            '--ldns-library', str(args.ldns_library), '--parent-netns', os.readlink('/proc/self/ns/net')]
        command += ['--dotnet', str(args.dotnet), '--runner', str(args.output / 'bin')] if args.role == 'original' else ['--daemon', str(args.daemon)]
        with (folder / 'worker.log').open('wb') as output:
            subprocess.run(command, cwd=ROOT, stdout=output, stderr=subprocess.STDOUT, check=True, timeout=45)
        record['results'].append(json.loads((folder / 'report.json').read_bytes()))
        print(args.role, scenario, repeat, 'captured', flush=True)
    require(all(sha(ROOT / path) == value for path, value in record['source_sha256'].items()) and
            subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip() == commit and
            not subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], cwd=ROOT), 'positive capture sources changed')
    (args.output / 'report.json').write_text(json.dumps(record, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='operation', required=True)
    for mode in ('capture', 'trial'):
        sub = modes.add_parser(mode)
        sub.add_argument('--role', choices=('original', 'stock', 'observer'), required=True)
        sub.add_argument('--output', type=Path, required=True)
        sub.add_argument('--peer', type=Path, required=True)
        sub.add_argument('--ldns-library', type=Path, required=True)
        sub.add_argument('--dotnet', type=Path)
        sub.add_argument('--daemon', type=Path)
        if mode == 'capture':
            sub.add_argument('--peer-build', type=Path, required=True)
            sub.add_argument('--reference-bin', type=Path)
            sub.add_argument('--build-info', type=Path)
            sub.add_argument('--observer-source', type=Path)
        else:
            sub.add_argument('--scenario', choices=load_spec()['scenarios'], required=True)
            sub.add_argument('--repeat', choices=('a', 'b'), required=True)
            sub.add_argument('--parent-netns', required=True)
            sub.add_argument('--runner', type=Path)
    args = parser.parse_args()
    if args.operation == 'capture':
        capture(args)
    else:
        asyncio.run(trial(args))
