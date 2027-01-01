"""Capture native and explicit-forwarder quiescence blocks independently.

Isolated resolver modes identify the physical record each path executes.
The optimized image can share a record between modes. Disabled reporting and an unconfigured resolver are
negative controls; reversed ordinary/instrumented runs check observable parity.
These observations establish path attribution, not complete predicate coverage.
"""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import time

from compare_policy_lists import require
from runtime_source import capture_runtime_source, same_runtime_source, validate_runtime_source
from s03_cohort import CURRENT, ROOT
from s03_physical_profile import read


SELF = 'tools/reference/quiescence_copies.py'
SOURCES = (SELF, 'tools/reference/s03_physical_profile.py',
           'tools/reference/s03_linked_counters.py', 'tools/reference/runtime_source.py',
           'tools/reference/s03_cohort.py',
           'crates/tdns-transport/src/connection_pool/resources.rs',
           'crates/tdns-resolver/src/pool.rs', 'crates/tdns-resolver/src/forwarder_resources.rs',
           'crates/tdnsd/src/main.rs')
PROFILES = [(mode, reporting, signals) for mode in ('none', 'native', 'explicit')
            for reporting, signals in ((False, 1), (True, 0), (True, 1), (True, 2))]
WAIT = 10


def sha(path):
    """Hash archived bytes without normalizing their representation."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sources(commit, *, current=True):
    """Bind the producer and its Rust call sites to committed bytes."""
    result = {p: hashlib.sha256(subprocess.check_output(
        ['git', 'show', commit + ':' + p], cwd=ROOT)).hexdigest() for p in SOURCES}
    require(not current or all(sha(ROOT / p) == digest for p, digest in result.items()),
            'quiescence producer source differs or is uncommitted')
    return result


def bindings(cohort=CURRENT):
    """Select the source cohort and symbol without merging its physical copies."""
    cohort = Path(cohort)
    mapping = json.loads((cohort / 'mapping-dispositions.json').read_bytes())
    build = json.loads((cohort / 'build.json').read_bytes())
    ordinary = json.loads((cohort / 'multi-interface-udp.json').read_bytes())
    require(mapping['inventory_sha256'] == sha(cohort / 'inventory.json.gz') and
            mapping['binary_sha256'] == build['binary_sha256'] and
            same_runtime_source(ROOT, ordinary['source_commit'], build['source_commit']),
            'quiescence source cohort differs')
    symbol, = [name for name in mapping['functions'] if name.endswith('ConnectionBudgetSnapshot9quiescent')]
    return mapping, build, ordinary, symbol


def schedule():
    """Reverse both case and binary order to check instrumentation independently."""
    for order, profiles, roles in (('forward', PROFILES, ('ordinary', 'instrumented')),
                                    ('reverse', PROFILES[::-1], ('instrumented', 'ordinary'))):
        for mode, reporting, signals in profiles:
            for role in roles:
                yield order, mode, reporting, signals, role


def wait_for(predicate, process, stderr):
    """Bound readiness waits and surface daemon failures before signaling it."""
    deadline = time.monotonic() + WAIT
    while not predicate():
        require(process.poll() is None, 'quiescence daemon exited: ' + stderr.read_text()[-2000:])
        require(time.monotonic() < deadline, 'quiescence observation deadline')
        time.sleep(.005)


def observations(stderr):
    """Retain measured idle ownership; absent resolver modes stay unavailable."""
    frames = []
    counter_lines = 0
    for line in stderr.splitlines():
        if line.startswith(('transport=', 'event=')):
            require(line.endswith('count=0'), 'idle quiescence trial performed resolver or transport work')
            counter_lines += 1
        if line.startswith('resource_budget version=3 '):
            phase = dict(part.split('=', 1) for part in line.split()[1:])['phase']
            frames.append(dict(phase=phase))
        for mode, prefix in (('native', 'native_resource_budget '), ('explicit', 'forwarder_resource_budget ')):
            if line.startswith(prefix):
                require(frames, 'resolver resource sample has no enclosing frame')
                fields = dict(part.split('=', 1) for part in line.split()[1:])
                if fields.get('unavailable') == 'true':
                    frames[-1][mode] = None
                else:
                    keys = ('managed_connections_reserved', 'managed_connections_claimed',
                            'managed_connection_waiters', 'managed_quic_retiring_reservations',
                            'managed_upstream_connections_reserved', 'managed_upstream_connections_claimed',
                            'managed_upstream_waiters', 'managed_upstream_quic_retiring_reservations')
                    frames[-1][mode] = dict(version=int(fields['version']), quiescent=fields['quiescent'],
                        owners={key: int(fields[key]) for key in keys})
    return dict(frames=frames, transport_snapshots=stderr.count('transport_counters version=1'),
                counter_lines=counter_lines)


def profile(raw, mapping, symbol, llvm, output, binary):
    """Cross-check each raw block with LLVM before interpreting its branches."""
    copies = read(raw.read_bytes(), mapping, binary=binary)[symbol]
    result = subprocess.run([str(llvm), 'show', '--counts', '--function=' + symbol, str(raw)],
                            capture_output=True, check=True, text=True, timeout=30)
    output.write_text(result.stdout)
    expected = 'Counters:\n'
    cfg = int(mapping['functions'][symbol]['live_mapping']['cfg'], 16)
    for block in copies:
        count, *rest = block['counters']
        expected += (f'  {symbol}:\n    Hash: {cfg:#x}\n    Counters: 6\n'
                     f'    Function count: {count}\n    Block counts: {rest}\n')
    expected += f'Instrumentation level: Front-end\nFunctions shown: {len(copies)}\n'
    require(not result.stderr and result.stdout.startswith(expected),
            'LLVM quiescence physical-block cross-check differs')
    return copies


def archive_profile(raw):
    """Store the exact raw profile losslessly without retaining its expanded copy."""
    data = raw.read_bytes()
    archive = raw.with_name(raw.name + '.gz')
    temporary = archive.with_name('.' + archive.name + '.tmp')
    encoded = gzip.compress(data, compresslevel=6, mtime=0)
    temporary.write_bytes(encoded)
    require(gzip.decompress(temporary.read_bytes()) == data,
            'compressed quiescence profile does not reconstruct the raw bytes')
    os.replace(temporary, archive)
    raw.unlink()
    return hashlib.sha256(data).hexdigest(), sha(archive)


def trial(folder, binary, case, mapping, symbol, llvm):
    """Sample a fresh idle daemon and positively control the upstream observer."""
    order, mode, reporting, signals, role = case
    folder.mkdir(mode=0o700)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        peer.bind(('127.0.0.12', 0))
        probe.sendto(b'quiescence-observer-control', peer.getsockname())
        require(select.select([peer], [], [], WAIT)[0] and
                peer.recvfrom(1024)[0] == b'quiescence-observer-control', 'peer observer positive control failed')
        target = '127.0.0.12:' + str(peer.getsockname()[1])
        command = [str(binary), '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0']
        if reporting:
            command.append('--resource-report')
        if mode == 'native':
            config = folder / 'resolver.json'
            config.write_text(json.dumps(dict(views=[dict(clients='127.0.0.0/8', default=dict(
                mode='udp', address=target, source='127.0.0.22', validate=False))])))
            command += ['--resolver-config', str(config)]
        elif mode == 'explicit':
            command += ['--upstream-udp', target]
        raw = folder / 'run.profraw'
        stdout, stderr = folder / 'stdout', folder / 'stderr'
        with stdout.open('w') as out, stderr.open('w') as err:
            process = subprocess.Popen(command, stdout=out, stderr=err,
                                       env=os.environ | dict(LLVM_PROFILE_FILE=str(raw)))
            try:
                start = Path(f'/proc/{process.pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
                def ready():
                    # The listener message can precede signal-handler setup.
                    try:
                        status = Path(f'/proc/{process.pid}/status').read_text().splitlines()
                    except FileNotFoundError:
                        return False
                    caught = int(next(line.split()[1] for line in status if line.startswith('SigCgt:')), 16)
                    required = (1 << (signal.SIGUSR1 - 1)) | (1 << (signal.SIGTERM - 1))
                    return 'DNS listening on ' in stdout.read_text() and caught & required == required
                wait_for(ready, process, stderr)
                for index in range(signals):
                    process.send_signal(signal.SIGUSR1)
                    marker = 'resource_unmeasured version=4' if reporting else 'transport_counters version=1'
                    wait_for(lambda: stderr.read_text().count(marker) == index + 1, process, stderr)
                process.terminate()
                require(process.wait(timeout=WAIT) == 0, 'quiescence daemon shutdown failed')
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
        require(not select.select([peer], [], [], .01)[0], 'idle quiescence trial reached its upstream')
    row = dict(order=order, mode=mode, reporting=reporting, signals=signals, role=role,
               process=dict(pid=process.pid, start_ticks=int(start), namespace=os.readlink('/proc/self/ns/net')),
               peer_probe=True, peer_queries=0, exit_code=process.returncode,
               observations=observations(stderr.read_text()))
    files = ['stdout', 'stderr']
    if mode == 'native':
        files.append('resolver.json')
    if role == 'instrumented':
        require(raw.is_file(), 'instrumented quiescence profile missing')
        row['copies'] = profile(raw, mapping, symbol, llvm, folder / 'llvm.txt', binary)
        raw_digest, archive_digest = archive_profile(raw)
        row['raw_profile_sha256'] = raw_digest
        row['raw_profile_archive_sha256'] = archive_digest
        files += ['run.profraw.gz', 'llvm.txt']
    else:
        require(not raw.exists(), 'ordinary daemon unexpectedly emitted a coverage profile')
        row['copies'] = None
    row['raw_sha256'] = {name: sha(folder / name) for name in files}
    return row


def capture(work, instrumented, ordinary, cohort=CURRENT):
    """Capture two full schedules, then validate without assigning coverage credit."""
    require(socket.if_nameindex() == [(1, 'lo')], 'quiescence capture requires an isolated loopback namespace')
    parent = os.environ['TDNS_QUIESCENCE_PARENT_NETNS']
    require(os.readlink('/proc/self/ns/net') != parent, 'quiescence namespace was not isolated')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    inputs = sources(commit)
    mapping, build, baseline, symbol = bindings(cohort)
    validate_runtime_source(build['runtime_source'], ROOT, build['source_commit'])
    binaries = dict(instrumented=instrumented, ordinary=ordinary)
    digests = {role: sha(binary) for role, binary in binaries.items()}
    require(digests == dict(instrumented=build['binary_sha256'], ordinary=baseline['binary_sha256']),
            'quiescence executable identity differs')
    work.mkdir(mode=0o700)
    (work / 'paths.json').write_text(json.dumps({role: str(path) for role, path in binaries.items()}))
    llvm = Path(subprocess.check_output(['rustc', '+nightly-2026-11-09', '--print', 'sysroot'], text=True).strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata'
    report = dict(schema=1, case='S01-RESOURCE-001/quiescence-copies', capture_commit=commit,
                  build_source_commit=build['source_commit'], runtime_source=capture_runtime_source(ROOT, commit),
                  sources=inputs, binary_sha256=digests, symbol=symbol, llvm_sha256=sha(llvm),
                  inventory_sha256=sha(Path(cohort) / 'inventory.json.gz'),
                  mapping_sha256=sha(Path(cohort) / 'mapping-dispositions.json'),
                  ordinary_record_sha256=sha(Path(cohort) / 'multi-interface-udp.json'), parent_namespace=parent,
                  scope='idle path attribution only; no accepted MC/DC pairs or complete predicate coverage', rows=[])
    for index, case in enumerate(schedule()):
        report['rows'].append(trial(work / str(index), binaries[case[-1]], case, mapping, symbol, llvm))
    require(digests == {role: sha(binary) for role, binary in binaries.items()} and sources(commit) == inputs,
            'quiescence capture inputs changed')
    from verify_quiescence_copies import validate
    report['physical_records'] = validate(report, cohort=cohort, require_current=False)['reconciled_copies']
    (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--instrumented', type=Path, required=True)
    parser.add_argument('--ordinary', type=Path, required=True)
    parser.add_argument('--cohort', type=Path, default=CURRENT)
    args = parser.parse_args()
    result = capture(args.work.resolve(), args.instrumented.resolve(), args.ordinary.resolve(), args.cohort.resolve())
    print(len(result['rows']), 'quiescence process observations captured and checked')
