"""Capture and replay S05-FAILURE-001 publication state on a disposable Rust daemon."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from compare_policy_lists import require
from compare_resolver_stale import check_record as check_typed_record
from runtime_source import capture_runtime_source, validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
POOL = Path('crates/tdns-resolver/src/pool.rs')
TOOLS = Path('tools/reference')
PROBE = TOOLS / 'expired_stale_cache_observer.rs'
REPLAY = TOOLS / 'replay_expired_stale_failure.py'
EVIDENCE = Path('evidence/s05')
INPUT = EVIDENCE / 'resolver-expired-stale-failure-inputs.json'
REFERENCE = EVIDENCE / 'resolver-expired-stale-failure-reference.json'
MARKER = 'synthetic-expired-stale-cache '
ANCHOR = '''            state.flights.remove(&self.key);
            sender.send_replace(Some(result));'''


def overlay(stock, probe):
    require(stock.count(ANCHOR) == 1, 'expired-stale publication hook changed')
    return stock.replace(ANCHOR, '''            state.flights.remove(&self.key);
            let snapshot = expired_stale_snapshot(&state, &self.key, self.limits);
            sender.send_replace(Some(result));
            drop(state);
            eprintln!("synthetic-expired-stale-cache {snapshot}");''') + '\n' + probe


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args, cwd=ROOT):
    return subprocess.check_output(['git', *args], cwd=cwd, text=True).strip()


def check_runs(runs, spec, expected):
    require([run['variant'] for run in runs] == ['stock', 'stock', 'observer', 'observer'],
            'missing stock or observer trial')
    pids = [run['pid'] for run in runs]
    require(all(type(pid) is int and pid > 0 for pid in pids) and len(set(pids)) == 4,
            'daemon process identity reused')
    binaries = [bytes.fromhex(run['daemon_sha256']) for run in runs]
    require(all(len(value) == 32 for value in binaries) and
            binaries[0] == binaries[1] != binaries[2] == binaries[3],
            'stock and observer binary identities differ from the build pair')
    for run in runs:
        check_typed_record(run['replies'], expected, 'wire outcome from the original')
        rows = run['snapshots']
        if run['variant'] == 'stock':
            require(rows == [], 'stock daemon emitted observer output')
            continue
        require(len(rows) == 3, 'expected prime, failure and recovery publications')
        for phase, row in zip(('prime', 'first', 'recovered'), rows, strict=True):
            require(row['pid'] == run['pid'] and row['question'] == spec['name'] + '.'
                    and row['need_signatures'] is True, 'publication process or question differs')
            require(all(type(row[key]) is int for key in
                        ('pid', 'flights', 'scopes', 'entries', 'order', 'bytes',
                         'failures', 'failure_order')), 'noninteger publication field')
            require(row['flights'] == row['scopes'] == 0, 'residual flight or scope index')
            failed = phase == 'first'
            require(row['entries'] == row['order'] == int(not failed)
                    and row['ordered_key'] is (not failed), 'positive cache membership differs')
            require(row['failures'] == row['failure_order'] == int(failed)
                    and row['ordered_failure_key'] is failed, 'failure cache membership differs')
            if failed:
                require(row['entry'] is None and row['bytes'] == 0,
                        'expired entry or byte charge retained')
                failure = row['failure']
                require(failure is not None
                        and failure['servfail_peer'] == f"127.0.0.1:{run['peer_port']}"
                        and type(failure['configured_secs']) is int
                        and type(failure['remaining_ms']) is int
                        and failure['configured_secs'] == spec['failure_ttl']
                        and (spec['failure_ttl'] - 1) * 1000 < failure['remaining_ms']
                        <= spec['failure_ttl'] * 1000, 'typed caller failure or deadline differs')
            else:
                entry = row['entry']
                require(row['failure'] is None and entry is not None
                        and entry['fresh'] is True and entry['eligible'] is True
                        and type(entry['ttl']) is int and type(entry['charge']) is int
                        and entry['ttl'] == expected[phase]['ttl']
                        and entry['retry_set'] is False and entry['retry_active'] is False
                        and entry['charge'] == row['bytes'] > 0,
                        'fresh cache entry, retry or byte charge differs')
    for i in (0, 2):
        require(runs[2]['snapshots'][i]['entry'] == runs[3]['snapshots'][i]['entry'],
                'fresh entry differs across independent daemons')


def check_record(record, *, require_current=True):
    commit = record['source_commit']
    require(record['case'] == 'S05-FAILURE-001' and record['schema'] == 1
            and record['rustc_version'].startswith('rustc 1.99.1 '), 'capture identity differs')
    subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT, check=True)
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    require(record['reference_tools_tree'] == git('rev-parse', f'{commit}:{TOOLS}'),
            'capture tools tree differs')
    def committed(path):
        return subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT)
    probe = committed(PROBE)
    if require_current:
        require(probe == (ROOT / PROBE).read_bytes(), 'publication probe differs from current source')
    instrumented = overlay(committed(POOL).decode(), probe.decode())
    require(hashlib.sha256(instrumented.encode()).hexdigest() == record['overlay_sha256'],
            'instrumented resolver source differs')
    for path in (INPUT, REFERENCE):
        require(hashlib.sha256(committed(path)).hexdigest() == record['fixtures'][str(path)]
                == digest(ROOT / path), 'original fixture identity differs')
    spec = json.loads((ROOT / INPUT).read_bytes())
    original = json.loads((ROOT / REFERENCE).read_bytes())
    require(original['input_sha256'] == record['fixtures'][str(INPUT)], 'reference input differs')
    check_runs(record['runs'], spec, original['observation']['replies'])


def capture():
    commit = git('rev-parse', 'HEAD')
    runtime = capture_runtime_source(ROOT, commit)
    require(not git('status', '--porcelain', '--', str(TOOLS), str(INPUT), str(REFERENCE)),
            'commit capture tools and fixtures before measuring')
    directory = ROOT / '.reference/expired-stale-cache'
    directory.mkdir(parents=True, exist_ok=True)
    run_dir = Path(tempfile.mkdtemp(prefix='capture.', dir=directory))
    print(f'Builds and raw logs: {run_dir}', file=sys.stderr, flush=True)
    src = run_dir / 'source'
    git('worktree', 'add', '--detach', str(src), commit)
    try:
        env = dict(os.environ, CARGO_TARGET_DIR=str(run_dir / 'target'), CARGO_INCREMENTAL='0',
                   CARGO_PROFILE_DEV_DEBUG='0', TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net'))
        runs = []
        for variant in ('stock', 'observer'):
            if variant == 'observer':
                pool = src / POOL
                pool.write_text(overlay(pool.read_text(), (src / PROBE).read_text()))
                overlay_sha = digest(pool)
            with (run_dir / f'{variant}-build.log').open('w') as log:
                subprocess.run(['cargo', '+1.99.1', 'build', '--offline', '--locked', '-p', 'tdnsd'],
                               env=env, cwd=src, stdout=log, stderr=subprocess.STDOUT, check=True)
            binary = run_dir / 'target/debug/tdnsd'
            binary_sha = digest(binary)
            for label in ('a', 'b'):
                log = run_dir / f'{variant}-{label}.log'
                with log.open('w') as stderr:
                    output = subprocess.check_output(
                        ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                         '-B', str(REPLAY), str(binary), '--observe'],
                        cwd=src, env=env, stderr=stderr)
                run = json.loads(output)
                require(run['daemon_sha256'] == binary_sha, 'running executable differs from build')
                rows = [json.loads(line.removeprefix(MARKER)) for line in log.read_text().splitlines()
                        if line.startswith(MARKER)]
                runs.append(dict(run, variant=variant, snapshots=rows))
        record = dict(schema=1, case='S05-FAILURE-001', source_commit=commit,
                      runtime_source=runtime, reference_tools_tree=git('rev-parse', f'{commit}:{TOOLS}'),
                      rustc_version=subprocess.check_output(['rustc', '+1.99.1', '-V'],
                                                            cwd=src, text=True).strip(),
                      fixtures={str(p): digest(src / p) for p in (INPUT, REFERENCE)},
                      overlay_sha256=overlay_sha, runs=runs)
        check_record(record)
        require(git('rev-parse', 'HEAD') == commit, 'checkout moved during capture')
        result = run_dir / f'resolver-expired-stale-cache-{commit[:7]}.json'
        result.write_text(json.dumps(record, indent=2) + '\n')
        destination = ROOT / EVIDENCE / result.name
        os.link(result, destination)
        print(destination)
    finally:
        git('worktree', 'remove', '--force', str(src))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--capture', action='store_true')
    mode.add_argument('--verify', type=Path)
    args = parser.parse_args()
    if args.capture:
        capture()
    else:
        check_record(json.loads(args.verify.read_bytes()))
