"""Capture original-first default-worker retry deadlines with controlled late replies."""

import argparse
import contextlib
import json
import os
from pathlib import Path
from queue import SimpleQueue
import select
import shutil
import socket
import subprocess
import sys
import time

from capture_process import collect_profiles, run_trial
from compare_policy_lists import require
from runtime_source import capture_runtime_source, validate_runtime_source
import waiter_retry_case as case

parent = case.parent
ROOT = case.ROOT


def prepare(work, reference, native_parent):
    from audit_waiter_deadlines import audit
    import verify_waiter_deadlines as previous
    require(audit(native_parent) == previous.verify() == 32, 'retry native parent is not qualified')
    baseline = json.loads((native_parent / 'build-record.json').read_bytes())
    published_path = previous.FOLDER / 'report.json'
    reference_record = dict(path=published_path.relative_to(ROOT).as_posix(), sha256=parent.sha(published_path))
    case.native_parent_reference(reference_record)
    published = json.loads(published_path.read_bytes())
    require(baseline == published['build'], 'retry native parent build substituted')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    sources = case.source(commit, current=True, native_parent=reference_record)
    runtime = capture_runtime_source(ROOT, commit)
    project = work / 'original-project'; project.mkdir()
    (project / 'Program.cs').write_text(case.original_source())
    for path, name in ((parent.case.original.PROBE, 'WaiterInspector.cs'),
                       (parent.case.CS_CLIENTS, 'DeadlineClient.cs'),
                       (parent.case.original.PROJECT, 'WaiterRetryDeadlines.csproj')):
        shutil.copyfile(ROOT / path, project / name)
    command = ['dotnet', 'build', str(project / 'WaiterRetryDeadlines.csproj'), '-c', 'Release',
               '-p:RestoreLockedMode=true', '-p:Deterministic=true', '-p:EnableSourceLink=false',
               '-p:IncludeSourceRevisionInInformationalVersion=false', '-p:ReferenceBin=' + str(reference),
               '-o', str(work / 'original-bin')]
    with (work / 'original-build.log').open('w') as stream:
        subprocess.run(command, env=parent.case.original.environment(), stdout=stream, stderr=subprocess.STDOUT, check=True)
    require(not (work / 'original-bin/Microsoft.Bcl.Cryptography.dll').exists(), 'excluded reference dependency copied')
    binaries = parent.binaries(native_parent)
    shutil.copy2(binaries['stock'], work / 'stock-daemon')
    shutil.copy2(binaries['observer'], work / 'observer-daemon')
    (work / 'stock.path').write_text(str(work / 'stock-daemon') + '\n')
    (work / 'legacy.path').write_text(str(binaries['legacy']) + '\n')
    (work / 'native-parent.path').write_text(str(native_parent) + '\n')
    record = dict(schema=1, source_commit=commit, source_sha256=sources, runtime_source=runtime,
                  native_parent=reference_record, native_parent_sha256=reference_record['sha256'],
                  stock=baseline['stock'], observer=baseline['observer'], legacy=baseline['legacy'],
                  original=dict(binary_sha256=parent.sha(work / 'original-bin/WaiterRetryDeadlines.dll'),
                                program_sha256=parent.sha(project / 'Program.cs'),
                                build_log_sha256=parent.sha(work / 'original-build.log'),
                                sdk=subprocess.check_output(['dotnet', '--version'], env=parent.case.original.environment(), text=True).strip()))
    (work / 'build-record.json').write_text(json.dumps(record, indent=2) + '\n')


def binaries(work):
    return dict(legacy=Path((work / 'legacy.path').read_text().strip()),
                original=work / 'original-bin/WaiterRetryDeadlines.dll',
                stock=work / 'stock-daemon', observer=work / 'observer-daemon')


def check_binaries(work, build):
    for role, path in binaries(work).items():
        require(parent.sha(path) == build[role]['binary_sha256'], 'retry executable changed: ' + role)


def wait_for_second_caller(elapsed, delay_ms):
    """Count peer setup against the interval measured from the first send."""
    while (remaining := delay_ms - elapsed()) > 0:
        time.sleep(remaining / 1000)


def native_trial(trial, role, pair, order, binary):
    spec = case.spec(); listener = ('127.0.0.1', 54073)
    path = trial / 'resolver.json'; path.write_text(json.dumps(case.native_config(caller_ms=spec['caller_ms'])))
    def record(event, **values):
        with (trial / 'raw.jsonl').open('a') as stream:
            stream.write(json.dumps(dict(event=event, **values)) + '\n')
    queries = [parent.query_wire(index) for index in range(3)]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(('127.0.0.12', 8854)); peer.settimeout(spec['ingress_ms'] / 1000)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
            control.bind(('127.0.0.1', 0)); control.sendto(b'retry-peer-control', peer.getsockname())
            marker, endpoint = peer.recvfrom(1024)
            require(marker == b'retry-peer-control' and endpoint == control.getsockname(), 'retry peer observer failed')
        command = ['taskset', '-c', str(min(os.sched_getaffinity(0))), str(binary), '--admin-listen', '127.0.0.1:0',
                   '--dns-listen', '127.0.0.1:54073', '--resolver-config', str(path),
                   '--dns-request-timeout-ms', str(spec['ingress_ms'])]
        with (trial / 'daemon.stderr').open('w') as errors, subprocess.Popen(command, stdout=subprocess.PIPE, stderr=errors, bufsize=0) as process:
            try:
                until = time.monotonic() + 6
                while True:
                    require(time.monotonic() < until and process.poll() is None, 'retry daemon not ready')
                    if not select.select([process.stdout], [], [], .1)[0]: continue
                    line = process.stdout.readline().decode().strip()
                    if line.startswith('DNS listening on '):
                        require(line == 'DNS listening on 127.0.0.1:54073', 'retry listener differs'); break
                record('ready', pid=process.pid, role=role, peer_observer_control=True,
                       netns=os.readlink('/proc/self/ns/net'), parent_netns=os.environ['TDNS_DEADLINE_PARENT_NETNS'])
                with contextlib.ExitStack() as stack:
                    clients = []
                    for protocol, source in zip([*pair, 'udp'], spec['clients'], strict=True):
                        client = parent.Client(protocol, source, listener); stack.callback(client.close); clients.append(client)
                    witnesses = [c.witness() for c in clients]
                    start = time.monotonic()
                    def elapsed(): return (time.monotonic() - start) * 1000
                    def send_response(kind, wire, endpoint):
                        sent = peer.sendto(wire, endpoint)
                        record('peer-response', kind=kind, wire_hex=wire.hex(), endpoint=list(endpoint),
                               elapsed_ms=elapsed(), sent_bytes=sent)
                    clients[0].send(queries[0]); record('client-send', index=0, wire_hex=queries[0].hex())
                    first, first_endpoint = peer.recvfrom(4096)
                    record('peer-query', kind='edns', wire_hex=first.hex(), endpoint=list(first_endpoint), elapsed_ms=elapsed())
                    wait_for_second_caller(elapsed, spec['second_delay_ms'])
                    second_sent = elapsed(); clients[1].send(queries[1])
                    record('client-send', index=1, wire_hex=queries[1].hex())
                    retry, retry_endpoint = peer.recvfrom(4096)
                    record('peer-query', kind='plain', wire_hex=retry.hex(), endpoint=list(retry_endpoint), elapsed_ms=elapsed())
                    early = clients[0].receive(); first_reply = elapsed()
                    record('client-reply-before-release', index=0, wire_hex=early.hex())
                    time.sleep(spec['release_after_timeout_ms'] / 1000)
                    def send_late():
                        send_response('late-edns', case.response(first, spec['late_answer'], edns=True, ttl=spec['ttl']), first_endpoint)
                        time.sleep(spec['late_delay_ms'] / 1000)
                        require(not select.select([peer, clients[1].socket], [], [], 0)[0], 'late reply changed pending or completed native caller')
                        record('after-late', elapsed_ms=elapsed(), no_unread_client_reply=True, no_extra_peer=True)
                    if order == 'edns-before-plain': send_late()
                    require(not select.select([peer], [], [], 0)[0], 'retry unexpected additional peer request')
                    released = elapsed(); send_response('plain', case.response(retry, spec['answer'], edns=False, ttl=spec['ttl']), retry_endpoint)
                    later = clients[1].receive(); second_reply = elapsed()
                    record('client-reply', index=1, wire_hex=later.hex())
                    if order == 'edns-after-plain': send_late()
                    clients[2].send(queries[2]); warm = clients[2].receive()
                    record('warm', query_hex=queries[2].hex(), reply_hex=warm.hex())
                    require(not select.select([peer, *(c.socket for c in clients)], [], [], spec['quiet_ms'] / 1000)[0], 'retry late peer/client work')
                    record('complete', clocks=dict(second_sent_ms=second_sent, first_reply_ms=first_reply,
                           release_ms=released, second_reply_ms=second_reply), clients=witnesses)
            finally:
                process.terminate()
                try: process.wait(timeout=4)
                except subprocess.TimeoutExpired: process.kill(); process.wait()
                record('stopped', pid=process.pid, exit_code=process.returncode)
                require(process.returncode == 0, 'retry daemon failed graceful shutdown')


def worker(work, role, mode, order, token, repeat):
    build = json.loads((work / 'build-record.json').read_bytes()); check_binaries(work, build)
    require(os.readlink('/proc/self/ns/net') != os.environ['TDNS_DEADLINE_PARENT_NETNS'], 'retry worker not isolated')
    require([r['ifname'] for r in json.loads(subprocess.check_output(['ip', '-j', 'link'], text=True))] == ['lo'], 'retry external link')
    for family in ('-4', '-6'):
        require(not json.loads(subprocess.check_output(['ip', '-j', family, 'route'], text=True)), 'retry external route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    trial = work / f'{role}-{mode}-{order}-{token}-{repeat}'; trial.mkdir(); pair = token.split('-')
    if role in ('legacy', 'original'):
        schedule = case.spec()
        spec = json.loads((ROOT / schedule['parents']['inputs']['path']).read_bytes())
        if mode == 'deadline': spec.update(same_key_callers=2, client_timeout_ms=schedule['caller_ms'], forwarder_timeout_ms=schedule['original_peer_ms'])
        if role == 'original':
            spec.update(mode=mode, transports=pair, response_order=order, **{k: schedule[k] for k in (
                'second_delay_ms', 'attachment_observation_ms', 'release_after_timeout_ms', 'late_answer', 'late_delay_ms')})
        path = trial / 'inputs.json'; path.write_text(json.dumps(spec)); (trial / 'config').mkdir()
        command = ['taskset', '-c', str(min(os.sched_getaffinity(0))), os.environ['TDNS_REFERENCE_DOTNET'], str(binaries(work)[role]),
                   os.environ['TDNS_DEADLINE_PARENT_NETNS'], str(ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'),
                   str(ROOT / 'evidence/s04/core-wire-reference.json'), str(path), str(trial / 'config')]
        os.execvpe(command[0], command, parent.case.original.environment())
    elif mode == 'common':
        parent.native_trial(work, trial, role, mode, pair, binaries(work)[role])
    else:
        native_trial(trial, role, pair, order, binaries(work)[role])
    check_binaries(work, build)


def trial_name(profile):
    role, mode, order, pair, repeat = profile
    return f"{role}-{mode}-{order}-{'-'.join(pair)}-{repeat}"


def collect(work, workers=1):
    """Freeze every original result before launching any candidate process.

    Each concurrent trial owns one CPU and an isolated network namespace.
    Keep the canonical schedule order regardless of process completion order.
    """
    import verify_waiter_retry_deadlines as verify
    cpus = sorted(os.sched_getaffinity(0))
    require(type(workers) is int and 1 <= workers <= min(8, len(cpus)),
            'retry workers must be 1 through 8 and fit the available CPUs')
    slots = SimpleQueue()
    for cpu in cpus[:workers]:
        slots.put(cpu)
    build = json.loads((work / 'build-record.json').read_bytes())
    validate_runtime_source(build['runtime_source'], ROOT, build['source_commit'])
    require(case.source(build['source_commit'], current=True, native_parent=build.get('native_parent')) ==
            build['source_sha256'], 'retry producer changed')
    check_binaries(work, build)
    expected = verify.RetryExpectations()
    profiles = case.profiles()
    originals = [p for p in profiles if p[0] in ('legacy', 'original')]
    candidates = [p for p in profiles if p[0] in ('stock', 'observer')]
    require(originals and candidates and profiles == originals + candidates, 'retry phase order differs')
    outputs = [work / 'original-results.json', work / 'report.json']
    for profile in profiles:
        name = trial_name(profile)
        outputs.extend((work / name, work / (name + '.log')))
    require(not any(path.exists() or path.is_symlink() for path in outputs), 'retry output already exists')
    parent_netns = os.readlink('/proc/self/ns/net')

    def capture(profile):
        role, mode, order, pair, repeat = profile
        name = trial_name(profile)
        log = work / (name + '.log')
        cpu = slots.get()
        try:
            run_trial(['taskset', '-c', str(cpu), 'unshare', '-Urn', sys.executable, '-B',
                       str(ROOT / case.SELF), '--parent-netns', parent_netns, '--worker', str(work),
                       role, mode, order, '-'.join(pair), repeat], cwd=ROOT, log=log, timeout=25)
        finally:
            slots.put(cpu)
        check_binaries(work, build)
        if role in ('legacy', 'original'):
            observation = verify.normalize_original(log, mode, pair, order)
        else:
            observation = verify.normalize_native(work / name, mode, pair, order)
        row = dict(role=role, mode=mode, order=order, transports=pair, repeat=repeat,
                   log_sha256=parent.sha(log), observation=observation)
        verify.validate_observation(row, build, expected=expected)
        return row

    rows = collect_profiles(originals, capture, workers)
    (work / 'original-results.json').write_text(json.dumps(rows, separators=(',', ':')) + '\n')
    rows.extend(collect_profiles(candidates, capture, workers))
    spec = expected.spec
    report = dict(schema=spec['schema'], case=spec['case'], schedule=spec['schedule'], build=build, results=rows)
    report['comparison'] = verify.comparison(rows)
    verify.validate(report)
    (work / 'report.json').write_text(json.dumps(report, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', type=Path); parser.add_argument('--reference', type=Path)
    parser.add_argument('--native-parent', type=Path); parser.add_argument('--collect', type=Path)
    parser.add_argument('--workers', type=int, default=1, help='concurrent isolated trials per phase (1-8)')
    parser.add_argument('--parent-netns', help=argparse.SUPPRESS)
    parser.add_argument('--worker', nargs=6, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        require(args.parent_netns, 'retry worker missing parent namespace')
        os.environ['TDNS_DEADLINE_PARENT_NETNS'] = args.parent_netns
        worker(Path(args.worker[0]), *args.worker[1:])
    elif args.prepare:
        require(args.reference is not None and args.native_parent is not None, 'retry build inputs missing')
        args.prepare.mkdir(parents=True, exist_ok=True)
        prepare(args.prepare.resolve(), args.reference.resolve(), args.native_parent.resolve())
    else:
        require(args.collect is not None, 'select retry preparation or capture')
        collect(args.collect.resolve(), args.workers)
