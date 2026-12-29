"""Run original-first caller deadlines with isolated stock/observer daemon controls."""

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import socket
import struct
import subprocess
import sys
import time

from capture_process import run_trial
from committed_sources import source_digests
from compare_policy_lists import read_capture, require
from runtime_source import capture_runtime_source, validate_runtime_source
import waiter_deadline_case as case

ROOT = case.ROOT
SELF = 'tools/reference/capture_waiter_deadlines.py'
SOURCES = tuple(dict.fromkeys((case.INPUT, case.RUST_PROBE, case.CS_BODY, case.CS_CLIENTS, SELF,
    'tools/reference/waiter_deadline_case.py', 'tools/reference/verify_waiter_deadlines.py',
    'tools/reference/runtime_source.py', *case.original.SOURCES,
    *(p['path'] for p in case.spec()['parents'].values()))))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source(commit, current=True):
    """Hash the producer revision. New captures also require matching local files."""
    values = source_digests(ROOT, commit, SOURCES)
    require(not current or all(sha(ROOT / p) == value for p, value in values.items()), 'deadline producer source is dirty')
    return values


def profiles():
    frozen = case.spec()
    common = [(role, 'common', ['udp', 'udp'], r) for role in ('legacy', 'original', 'stock', 'observer') for r in frozen['repeats']]
    deadlines = [(role, 'deadline', pair, r) for role in ('original', 'stock', 'observer')
                 for pair in frozen['transports'] for r in frozen['repeats']]
    return sorted(common + deadlines, key=lambda p: p[0] not in ('legacy', 'original'))


def prepare(work, reference, legacy, stock, stock_record, target):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    inputs = source(commit)
    runtime = capture_runtime_source(ROOT, commit)
    stock_meta = json.loads(stock_record.read_bytes())
    validate_runtime_source(stock_meta['runtime_source'], ROOT, stock_meta['source_commit'])
    require(sha(stock) == stock_meta['binary_sha256'], 'deadline frozen stock daemon changed')
    from native_stock_build import audit as audit_stock_build
    audit_stock_build(stock.parent, stock_meta)
    baseline = json.loads((ROOT / case.spec()['parents']['reference']['path']).read_bytes())
    require(sha(legacy) == baseline['provenance']['runner_dll_sha256'], 'deadline legacy original runner changed')
    project = work / 'original-project'; project.mkdir()
    (project / 'Program.cs').write_text(case.original_source((ROOT / case.original.BASE).read_text()))
    for name, path in (('WaiterInspector.cs', case.original.PROBE), ('DeadlineClient.cs', case.CS_CLIENTS),
                       ('WaiterDeadlines.csproj', case.original.PROJECT)):
        (project / name).write_bytes((ROOT / path).read_bytes())
    command = ['dotnet', 'build', str(project / 'WaiterDeadlines.csproj'), '-c', 'Release',
               '-p:RestoreLockedMode=true', '-p:Deterministic=true', '-p:EnableSourceLink=false',
               '-p:IncludeSourceRevisionInInformationalVersion=false', '-p:ReferenceBin=' + str(reference), '-o', str(work / 'original-bin')]
    with (work / 'original-build.log').open('w') as stream:
        subprocess.run(command, env=case.original.environment(), stdout=stream, stderr=subprocess.STDOUT, check=True)
    checkout = work / 'rust-checkout'
    # The observer only builds the daemon. Keep the evidence archive out of
    # this checkout, including during initial creation on small capture hosts.
    subprocess.run(['git', 'worktree', 'add', '--detach', '--no-checkout', str(checkout), commit],
                   cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    subprocess.run(['git', 'sparse-checkout', 'set', '--cone', 'crates', 'vendor', '.cargo'],
                   cwd=checkout, check=True)
    subprocess.run(['git', 'checkout', '--detach', commit], cwd=checkout, check=True, stdout=subprocess.DEVNULL)
    for path, modifier in ((case.POOL, case.pool_source), (case.NATIVE, case.native_source)):
        p = checkout / path; p.write_text(modifier(p.read_text()))
    require(subprocess.check_output(['git', 'diff', '--name-only'], cwd=checkout, text=True).splitlines() == [case.NATIVE, case.POOL],
            'deadline native observation modified other sources')
    cargo = ['cargo', '+1.99.1', 'build', '-p', 'tdnsd', '--locked', '--offline', '--features',
             'tdns-resolver/fixture-roots', '--message-format=json']
    environment = os.environ | dict(CARGO_TARGET_DIR=str(target), CARGO_PROFILE_DEV_DEBUG='0', CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='4')
    with (work / 'rust-build.log').open('w') as log, (work / 'rust-artifacts.jsonl').open('w') as artifacts:
        subprocess.run(cargo, cwd=checkout, env=environment, stdout=artifacts, stderr=log, check=True)
    shutil.copy2(target / 'debug/tdnsd', work / 'observer-daemon')
    require(sha(work / 'observer-daemon') != stock_meta['binary_sha256'],
            'deadline stock and observer daemon are identical; rebuild stock without the observer overlay')
    original_dll = work / 'original-bin/WaiterDeadlines.dll'
    record = dict(schema=1, source_commit=commit, source_sha256=inputs, runtime_source=runtime,
                  original=dict(binary_sha256=sha(original_dll), program_sha256=sha(project / 'Program.cs'),
                                build_log_sha256=sha(work / 'original-build.log'),
                                sdk=subprocess.check_output(['dotnet', '--version'], env=case.original.environment(), text=True).strip()),
                  legacy=dict(binary_sha256=sha(legacy)), stock=stock_meta,
                  observer=dict(binary_sha256=sha(work / 'observer-daemon'), pool_sha256=sha(checkout / case.POOL),
                                native_sha256=sha(checkout / case.NATIVE), build_log_sha256=sha(work / 'rust-build.log'),
                                artifact_sha256=sha(work / 'rust-artifacts.jsonl'), cargo=cargo,
                                rustc=subprocess.check_output(['rustc', '+1.99.1', '--version'], text=True).strip(),
                                environment={k: environment[k] for k in ('CARGO_PROFILE_DEV_DEBUG', 'CARGO_INCREMENTAL', 'CARGO_BUILD_JOBS')}))
    (work / 'build-record.json').write_text(json.dumps(record, indent=2) + '\n')
    (work / 'legacy.path').write_text(str(legacy) + '\n'); (work / 'stock.path').write_text(str(stock) + '\n')


def binaries(work):
    return dict(legacy=Path((work / 'legacy.path').read_text().strip()), original=work / 'original-bin/WaiterDeadlines.dll',
                stock=Path((work / 'stock.path').read_text().strip()), observer=work / 'observer-daemon')


def check_binaries(work, build):
    for role, path in binaries(work).items():
        digest = build[role]['binary_sha256']
        require(sha(path) == digest, 'deadline executable changed: ' + role)


class Client:
    def __init__(self, protocol, source, listener):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if protocol == 'udp' else socket.SOCK_STREAM)
        self.protocol = protocol
        self.socket.bind((source, 0)); self.socket.settimeout(4); self.socket.connect(listener)

    def witness(self):
        kind = self.socket.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
        return dict(socket_type='Dgram' if kind == socket.SOCK_DGRAM else 'Stream',
                    protocol='Udp' if kind == socket.SOCK_DGRAM else 'Tcp', source=self.socket.getsockname()[0],
                    destination=self.socket.getpeername()[0])

    def send(self, wire):
        self.socket.sendall(wire if self.protocol == 'udp' else struct.pack('!H', len(wire)) + wire)

    def receive(self):
        if self.protocol == 'udp': return self.socket.recv(4096)
        def exact(length):
            result = bytearray()
            while len(result) < length:
                part = self.socket.recv(length - len(result)); require(bool(part), 'deadline TCP EOF before reply')
                result.extend(part)
            return bytes(result)
        length, = struct.unpack('!H', exact(2)); require(length >= 12, 'deadline TCP frame is short')
        return exact(length)

    def close(self):
        self.socket.close()


def query_wire(index):
    data = json.loads((ROOT / case.spec()['parents']['packets']['path']).read_bytes())
    original = bytes.fromhex(data['client_queries_hex'][0])
    return (32500 + index).to_bytes(2, 'big') + original[2:]


def native_trial(work, trial, role, mode, pair, binary):
    frozen = case.spec(); listener = ('127.0.0.1', 54073)
    events = []
    def record(event, **values):
        row = dict(event=event, **values); events.append(row)
        with (trial / 'raw.jsonl').open('a') as stream: stream.write(json.dumps(row) + '\n')
    target = dict(address='127.0.0.12:8854', mode='udp', validate=False)
    config = dict(views=[dict(clients='127.0.0.0/8', default=target)],
                  limits=dict(workers=1, queue=0, waiters=4, entries=1,
                              client_ms=frozen['caller_ms'] if mode == 'deadline' else 2900, worker_ms=frozen['worker_ms']))
    path = trial / 'resolver.json'; path.write_text(json.dumps(config))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(('127.0.0.12', 8854)); peer.settimeout(4)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as positive:
            positive.bind(('127.0.0.1', 0)); positive.sendto(b'deadline-positive-control', peer.getsockname())
            observed, endpoint = peer.recvfrom(1024)
            require(observed == b'deadline-positive-control' and endpoint == positive.getsockname(), 'deadline peer observer failed')
        command = ['taskset', '-c', str(min(os.sched_getaffinity(0))), str(binary), '--admin-listen', '127.0.0.1:0',
                   '--dns-listen', '127.0.0.1:54073', '--resolver-config', str(path), '--dns-request-timeout-ms', str(frozen['ingress_ms'])]
        with (trial / 'daemon.stderr').open('w') as errors, subprocess.Popen(command, stdout=subprocess.PIPE, stderr=errors, bufsize=0) as process:
            try:
                until = time.monotonic() + 6
                while True:
                    require(time.monotonic() < until and process.poll() is None, 'deadline daemon not ready')
                    if not select.select([process.stdout], [], [], .1)[0]: continue
                    line = process.stdout.readline().decode().strip()
                    if line.startswith('DNS listening on '):
                        require(line == 'DNS listening on 127.0.0.1:54073', 'deadline listener differs'); break
                record('ready', pid=process.pid, role=role, peer_observer_control=True,
                       netns=os.readlink('/proc/self/ns/net'), parent_netns=os.environ.get('TDNS_DEADLINE_PARENT_NETNS'))
                count = 2 if mode == 'deadline' else 3
                protocols = [*pair, 'udp'] if mode == 'deadline' else ['udp'] * 4
                sources = frozen['clients'] if mode == 'deadline' else ['127.0.0.1'] * 4
                with contextlib.ExitStack() as stack:
                    clients = []
                    for protocol, source in zip(protocols, sources, strict=True):
                        client = Client(protocol, source, listener); stack.callback(client.close); clients.append(client)
                    witnesses = [c.witness() for c in clients]
                    start = time.monotonic()
                    clients[0].send(query_wire(0)); record('client-send', index=0, wire_hex=query_wire(0).hex())
                    upstream, endpoint = peer.recvfrom(4096)
                    require(endpoint[0] == '127.0.0.1', 'deadline actual peer source differs')
                    record('peer-query', wire_hex=upstream.hex(), source=endpoint[0])
                    second_sent = first_reply = released = second_reply = None
                    early = None
                    if mode == 'deadline':
                        time.sleep(frozen['second_delay_ms'] / 1000)
                        second_sent = (time.monotonic() - start) * 1000
                        clients[1].send(query_wire(1)); record('client-send', index=1, wire_hex=query_wire(1).hex())
                        early = clients[0].receive(); first_reply = (time.monotonic() - start) * 1000
                        record('client-reply-before-release', index=0, wire_hex=early.hex())
                        time.sleep(frozen['release_after_timeout_ms'] / 1000)
                    else:
                        for index in (1, 2):
                            clients[index].send(query_wire(index)); record('client-send', index=index, wire_hex=query_wire(index).hex())
                        time.sleep(.15)
                    require(not select.select([peer], [], [], 0)[0], 'deadline unexpected additional peer request')
                    packets = json.loads((ROOT / frozen['parents']['packets']['path']).read_bytes())
                    response = upstream[:2] + bytes.fromhex(packets['peer_reply_body_hex'])
                    released = (time.monotonic() - start) * 1000
                    record('release-peer', wire_hex=response.hex()); peer.sendto(response, endpoint)
                    replies = [early] if early is not None else []
                    for index in range(1 if early is not None else 0, count):
                        wire = clients[index].receive(); replies.append(wire); record('client-reply', index=index, wire_hex=wire.hex())
                    second_reply = (time.monotonic() - start) * 1000
                    clients[-1].send(query_wire(count)); warm = clients[-1].receive()
                    record('warm', query_hex=query_wire(count).hex(), reply_hex=warm.hex())
                    require(not select.select([peer, *(c.socket for c in clients)], [], [], frozen['quiet_ms'] / 1000)[0],
                            'deadline late peer/client work')
                    record('complete', clocks=dict(second_sent_ms=second_sent, first_reply_ms=first_reply,
                           release_ms=released, second_reply_ms=second_reply), clients=witnesses)
            finally:
                process.terminate()
                try: process.wait(timeout=4)
                except subprocess.TimeoutExpired: process.kill(); process.wait()
                record('stopped', pid=process.pid, exit_code=process.returncode)
                require(process.returncode == 0, 'deadline daemon failed graceful shutdown')
        return process.pid


def worker(work, role, mode, encoded_pair, repeat):
    build = json.loads((work / 'build-record.json').read_bytes()); check_binaries(work, build)
    require(os.readlink('/proc/self/ns/net') != os.environ['TDNS_DEADLINE_PARENT_NETNS'], 'deadline worker not isolated')
    require([r['ifname'] for r in json.loads(subprocess.check_output(['ip', '-j', 'link'], text=True))] == ['lo'], 'deadline external link')
    for family in ('-4', '-6'):
        require(not json.loads(subprocess.check_output(['ip', '-j', family, 'route'], text=True)), 'deadline external route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    pair = encoded_pair.split('-'); trial = work / f'{role}-{mode}-{encoded_pair}-{repeat}'; trial.mkdir()
    if role in ('legacy', 'original'):
        base = json.loads((ROOT / case.spec()['parents']['inputs']['path']).read_bytes())
        if mode == 'deadline':
            base.update(same_key_callers=2, client_timeout_ms=case.spec()['caller_ms'], forwarder_timeout_ms=case.spec()['original_peer_ms'])
        if role == 'original':
            base.update(mode=mode, transports=pair, second_delay_ms=case.spec()['second_delay_ms'],
                        attachment_observation_ms=case.spec()['attachment_observation_ms'],
                        release_after_timeout_ms=case.spec()['release_after_timeout_ms'])
        path = trial / 'inputs.json'; path.write_text(json.dumps(base)); (trial / 'config').mkdir()
        command = ['taskset', '-c', str(min(os.sched_getaffinity(0))), os.environ['TDNS_REFERENCE_DOTNET'], str(binaries(work)[role]),
                   os.environ['TDNS_DEADLINE_PARENT_NETNS'], str(ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'),
                   str(ROOT / 'evidence/s04/core-wire-reference.json'), str(path), str(trial / 'config')]
        os.execvpe(command[0], command, case.original.environment())
    else:
        native_trial(work, trial, role, mode, pair, binaries(work)[role])
        check_binaries(work, build)


def collect(work):
    from verify_waiter_deadlines import normalize_original, normalize_native, validate, comparison
    build = json.loads((work / 'build-record.json').read_bytes())
    require(source(build['source_commit']) == build['source_sha256'], 'deadline producer changed')
    check_binaries(work, build); rows = []
    previous = os.environ.get('TDNS_DEADLINE_PARENT_NETNS')
    os.environ['TDNS_DEADLINE_PARENT_NETNS'] = os.readlink('/proc/self/ns/net')
    try:
        for role, mode, pair, repeat in profiles():
            token = '-'.join(pair); name = f'{role}-{mode}-{token}-{repeat}'
            log = work / f'{name}.log'; require(not log.exists(), 'deadline trial already exists')
            run_trial(['unshare', '-Urn', sys.executable, '-B', str(ROOT / SELF), '--worker', str(work), role, mode, token, repeat],
                      cwd=ROOT, log=log, timeout=25)
            check_binaries(work, build)
            observation = normalize_original(log, mode, pair) if role in ('legacy', 'original') else normalize_native(work / name, mode, pair)
            rows.append(dict(role=role, mode=mode, transports=pair, repeat=repeat, log_sha256=sha(log), observation=observation))
            if len(rows) == 12:
                # All original controls and new schedules are frozen before native replay.
                (work / 'original-results.json').write_text(json.dumps(rows, separators=(',', ':')) + '\n')
    finally:
        if previous is None: os.environ.pop('TDNS_DEADLINE_PARENT_NETNS', None)
        else: os.environ['TDNS_DEADLINE_PARENT_NETNS'] = previous
    report = dict(schema=1, case=case.spec()['case'], schedule=case.spec()['schedule'], build=build, results=rows)
    report['comparison'] = comparison(rows)
    validate(report)
    (work / 'report.json').write_text(json.dumps(report, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', type=Path); parser.add_argument('--reference', type=Path)
    parser.add_argument('--legacy', type=Path); parser.add_argument('--stock', type=Path)
    parser.add_argument('--stock-record', type=Path); parser.add_argument('--target', type=Path)
    parser.add_argument('--collect', type=Path); parser.add_argument('--worker', nargs=5)
    args = parser.parse_args()
    if args.worker:
        worker(Path(args.worker[0]), *args.worker[1:])
    elif args.prepare:
        require(all(p is not None for p in (args.reference, args.legacy, args.stock, args.stock_record, args.target)), 'deadline build inputs missing')
        args.prepare.mkdir(parents=True, exist_ok=True)
        prepare(args.prepare.resolve(), args.reference.resolve(), args.legacy.resolve(), args.stock.resolve(), args.stock_record.resolve(), args.target.resolve())
    else:
        require(args.collect is not None, 'select deadline preparation or capture')
        collect(args.collect.resolve())
