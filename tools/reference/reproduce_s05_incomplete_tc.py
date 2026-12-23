"""Reconstruct the incomplete-TC failure with its exact corrected regression."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

from replay_resolver_service import require


ROOT = Path(__file__).resolve().parents[2]
CORRECTION = 'e3521b704c775e6705546da27146087f6e2e24c9'
TEST_PATH = 'crates/tdns-resolver/tests/tcp_fallback.rs'
TESTS = ('incomplete_correlated_tc_reply_still_retries_over_tcp',
         'incomplete_tc_with_wrong_id_cannot_start_tcp_retry')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def capture(args):
    fixture = subprocess.check_output(['git', 'show', CORRECTION + ':' + TEST_PATH], cwd=ROOT)
    lines = fixture.decode().splitlines()
    accept_line = next(index + 3 for index, line in enumerate(lines)
                       if 'let (mut stream, _) = timeout(Duration::from_secs(1), tcp.accept())' in line)
    args.output.mkdir(parents=True, exist_ok=True)
    runs = []
    for role, source, pin in (('before', args.before, CORRECTION + '^'),
                              ('after', args.after, CORRECTION)):
        commit = git('rev-parse', pin)
        require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip() == commit
                and (source / TEST_PATH).read_bytes() == fixture, 'TC regression source or fixture differs')
        changed = subprocess.check_output(['git', 'diff', '--name-only', 'HEAD'], cwd=source, text=True).splitlines()
        require(changed == ([TEST_PATH] if role == 'before' else []), 'unexpected TC regression overlay')
        environment = dict(os.environ, CARGO_TARGET_DIR=str(args.target / role), CARGO_INCREMENTAL='0',
                           CARGO_PROFILE_DEV_DEBUG='0', TMPDIR=str(args.output))
        command = ['cargo', '+1.99.1', 'test', '--locked', '--offline', '-p', 'tdns-resolver',
                   '--test', 'tcp_fallback', '--no-run', '--message-format=json']
        with (args.output / (role + '-build.log')).open('wb') as log:
            output = subprocess.check_output(command, cwd=source, env=environment, stderr=log, timeout=300)
        artifacts = [json.loads(line) for line in output.decode().splitlines()]
        binaries = [Path(row['executable']) for row in artifacts
                    if row.get('reason') == 'compiler-artifact' and row.get('executable') and
                    row['target']['name'] == 'tcp_fallback']
        require(len(binaries) == 1, 'TC regression executable missing')
        binary, = binaries
        digest = sha(binary.read_bytes())
        trials = []
        for test in TESTS:
            for repeat in ('a', 'b'):
                command = ['unshare', '--user', '--map-root-user', '--net', '--', 'sh', '-ec',
                           'ip link set lo up\nexec "$@"', 'regression', str(binary),
                           '--exact', test, '--nocapture']
                result = subprocess.run(command, cwd=source, env=environment, capture_output=True, timeout=15)
                log = result.stdout + result.stderr
                (args.output / (role + '-' + test + '-' + repeat + '.log')).write_bytes(log)
                failing = role == 'before' and test == TESTS[0]
                require(result.returncode == (101 if failing else 0) and b'running 1 test' in log,
                        'TC regression did not reach its expected result')
                if failing:
                    require((TEST_PATH + ':' + str(accept_line) + ':').encode() in log and
                            b'Elapsed(())' in log, 'TC regression failed outside TCP accept')
                else:
                    require(b'1 passed; 0 failed' in log, 'TC corrected or wrong-ID control failed')
                trials.append(dict(test=test, repeat=repeat, exit_code=result.returncode,
                                   log_sha256=sha(log), passed=not failing))
        require(sha(binary.read_bytes()) == digest, 'TC regression executable changed')
        runs.append(dict(role=role, source_commit=commit, crates_tree=git('rev-parse', commit + ':crates'),
                         test_origin=CORRECTION, test_sha256=sha(fixture), test_overlay=role == 'before',
                         cargo_lock_sha256=sha((source / 'Cargo.lock').read_bytes()),
                         binary_sha256=digest, trials=trials))
    record = dict(schema=1, case='S05-FORWARD-002', deviation='S05-TC-INCOMPLETE',
                  source_commit=git('rev-parse', 'HEAD'), collector_sha256=sha(Path(__file__).read_bytes()),
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '--version'], text=True).strip(),
                  failure_site=dict(path=TEST_PATH, line=accept_line, operation='one-second TCP accept'),
                  runs=runs)
    destination = args.output / 'regression.json'
    destination.write_text(json.dumps(record, indent=2) + '\n')
    print(destination)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('before', 'after', 'target', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    capture(parser.parse_args())
