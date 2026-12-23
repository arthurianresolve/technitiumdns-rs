"""Reproduce the malformed-UDP regression on its original and corrected Rust sources."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

from compare_policy_lists import require


ROOT = Path(__file__).resolve().parents[2]
CORRECTION = 'c473f381671af668058d466dfd3e6315113d118b'
TEST_PATH = 'crates/tdns-resolver/tests/sharing.rs'
TEST_NAME = 'malformed_late_udp_transaction_does_not_end_current_lookup'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def capture(args):
    fixture = subprocess.check_output(['git', 'show', CORRECTION + ':' + TEST_PATH], cwd=ROOT)
    args.output.mkdir(parents=True, exist_ok=True)
    runs = []
    for label, source, pin in (('before', args.before, CORRECTION + '^'),
                               ('after', args.after, CORRECTION)):
        commit = git('rev-parse', pin)
        require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip() == commit
                and (source / TEST_PATH).read_bytes() == fixture, 'regression source or test differs')
        changed = subprocess.check_output(['git', 'diff', '--name-only', 'HEAD'], cwd=source, text=True).splitlines()
        require(changed == ([TEST_PATH] if label == 'before' else []), 'unexpected regression overlay')
        env = dict(os.environ, CARGO_TARGET_DIR=str(args.target / label), CARGO_INCREMENTAL='0',
                   CARGO_PROFILE_DEV_DEBUG='0', TMPDIR=str(args.output))
        command = ['cargo', '+1.99.1', 'test', '--locked', '--offline', '-p', 'tdns-resolver',
                   '--test', 'sharing', '--no-run', '--message-format=json']
        with (args.output / (label + '-build.log')).open('wb') as log:
            build = subprocess.check_output(command, cwd=source, env=env, stderr=log, timeout=300)
        artifacts = [json.loads(line) for line in build.decode().splitlines()]
        executables = [row['executable'] for row in artifacts
                       if row.get('reason') == 'compiler-artifact' and row.get('executable')
                       and row['target']['name'] == 'sharing']
        require(len(executables) == 1, 'regression test executable missing')
        binary = Path(executables[0])
        binary_sha256 = sha(binary.read_bytes())
        trials = []
        for repeat in ('a', 'b'):
            command = ['unshare', '--user', '--map-root-user', '--net', '--', 'sh', '-ec',
                       'ip link set lo up\nexec "$@"', 'regression', str(binary),
                       '--exact', TEST_NAME, '--nocapture']
            result = subprocess.run(command, cwd=source, env=env, capture_output=True, timeout=20)
            log = result.stdout + result.stderr
            (args.output / (label + '-' + repeat + '.log')).write_bytes(log)
            expected_exit = 101 if label == 'before' else 0
            require(result.returncode == expected_exit and b'running 1 test' in log,
                    'regression did not reach the expected assertion')
            if label == 'before':
                require(b'assertion failed: timeout(Duration::from_millis(50), &mut lookup).await.is_err()' in log,
                        'regression failed at a different assertion')
            else:
                require(b'1 passed; 0 failed' in log, 'corrected regression did not pass')
            require(sha(binary.read_bytes()) == binary_sha256, 'regression executable changed')
            trials.append(dict(repeat=repeat, exit_code=result.returncode, log_sha256=sha(log),
                               assertion='lookup remains pending for 50 ms',
                               passed=label == 'after'))
        runs.append(dict(role=label, source_commit=commit, test_sha256=sha(fixture),
                         test_origin=CORRECTION, binary_sha256=binary_sha256,
                         cargo_lock_sha256=sha((source / 'Cargo.lock').read_bytes()),
                         crates_tree=git('rev-parse', commit + ':crates'),
                         test_overlay=label == 'before', trials=trials))
    record = dict(schema=1, case='S05-SHARING-002', deviation='S05-UDP-STALE-MALFORMED',
                  test=TEST_NAME, rustc=subprocess.check_output(['rustc', '+1.99.1', '--version'], text=True).strip(),
                  source_commit=git('rev-parse', 'HEAD'), collector_sha256=sha(Path(__file__).read_bytes()), runs=runs)
    destination = args.output / 'regression.json'
    destination.write_text(json.dumps(record, indent=2) + '\n')
    print(destination)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--before', required=True, type=Path)
    parser.add_argument('--after', required=True, type=Path)
    parser.add_argument('--target', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    capture(parser.parse_args())
