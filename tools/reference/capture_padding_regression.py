"""Build and audit S05-FORWARD-004 with the ordinary daemon in isolated loopback runs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from compare_policy_lists import require
from runtime_source import capture_runtime_source
from verify_encrypted_padding import validate_rust


ROOT = Path(__file__).resolve().parents[2]
TEST = 's05_forward_004_padding_stays_on_the_encrypted_upstream_hop'
TEST_PATH = 'crates/tdnsd/tests/forwarding_config.rs'
EDNS_PATH = 'crates/tdnsd/tests/forwarding_config/edns.rs'
BUILDS = {
    'padding-clean-build.log': ['test', '--release', '--locked', '--offline', '-p', 'tdnsd',
                                '--test', 'forwarding_config', '--no-run', '--message-format=json'],
    'padding-clean-normal-build.log': ['build', '--release', '--locked', '--offline', '-p', 'tdnsd',
                                       '--message-format=json'],
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def binaries(work):
    """Require the ordinary release daemon used by the default cache campaign."""
    release = work / 'target/release'
    paths = []
    for log, name in zip(BUILDS, ('forwarding_config', 'tdnsd'), strict=True):
        events = [json.loads(line) for line in (work / log).read_bytes().splitlines()]
        require(events[-1] == {'reason': 'build-finished', 'success': True}, 'padding build incomplete')
        artifact, = [event for event in events if event.get('executable') and event['target']['name'] == name]
        path = Path(artifact['executable'])
        require(artifact['fresh'] is False and not artifact['features'] and
                artifact['profile']['opt_level'] == '3' and artifact['profile']['debug_assertions'] is False and
                artifact['profile']['test'] is (name == 'forwarding_config') and
                path.resolve().is_relative_to(release) and path.is_file(),
                'padding build reused an artifact or selected a different profile')
        paths.append(path)
    require(paths[1] == release / 'tdnsd', 'padding daemon path differs')
    return paths


def worker(test, parent):
    child = os.readlink('/proc/self/ns/net')
    require(child != parent, 'padding namespace was reused')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    links = json.loads(subprocess.check_output(['ip', '-j', 'link']))
    require([row['ifname'] for row in links] == ['lo'] and all(
        not json.loads(subprocess.check_output(['ip', '-j', family, 'route'])) for family in ('-4', '-6')),
        'padding worker is not isolated')
    print(json.dumps(dict(parent=parent, child=child, pid=os.getpid())), flush=True)
    os.execv(test, [str(test), '--exact', TEST, '--nocapture'])


def capture(work):
    work.mkdir()
    env = os.environ | dict(CARGO_TARGET_DIR=str(work / 'target'), CARGO_INCREMENTAL='0')
    for log, command in BUILDS.items():
        with (work / log).open('xb') as stream:
            subprocess.run(['cargo', '+1.99.1', *command], cwd=ROOT, env=env, stdout=stream, check=True)
    test, daemon = binaries(work)
    digests = sha(test), sha(daemon)
    for repeat in 'ab':
        with (work / f'{repeat}.log').open('xb') as stream:
            subprocess.run(['unshare', '-Urn', sys.executable, '-B', __file__, str(work),
                            '--worker', os.readlink('/proc/self/ns/net')],
                           cwd=ROOT, check=True, stdout=stream, stderr=subprocess.STDOUT, timeout=60)
        require((sha(test), sha(daemon)) == digests, 'padding executable changed during capture')


def report(work, commit):
    test, daemon = binaries(work)
    trials = []
    for repeat in 'ab':
        path = work / f'{repeat}.log'
        first, *lines = path.read_text().splitlines()
        witness = json.loads(first)
        require(witness['child'] != witness['parent'] and f'test {TEST} ... ok' in lines and
                sum(line.startswith('test result: ok. 1 passed; 0 failed;') for line in lines) == 1,
                'padding worker did not pass the exact regression')
        trials.append(dict(repeat=repeat, exit_code=0, passed=1, log_sha256=sha(path), **witness))
    result = dict(schema=3, case='S05-FORWARD-004', source_commit=commit,
                  runtime_source=capture_runtime_source(ROOT, commit), test=TEST, test_path=TEST_PATH,
                  profile='release', edns_sha256=sha(ROOT / EDNS_PATH),
                  test_sha256=sha(ROOT / TEST_PATH), test_binary_sha256=sha(test), daemon_sha256=sha(daemon),
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '--version'], text=True).strip(),
                  cargo_lock_sha256=sha(ROOT / 'Cargo.lock'), features='default', passed=len(trials),
                  protocols=['dot', 'doh2'], query_padding=[False, True], peer_padding_bytes=31,
                  verified_replies=8 * len(trials), warm_peer_queries=0, isolated_target=True, trials=trials,
                  build_logs_sha256={log: sha(work / log) for log in BUILDS},
                  collector_sha256=sha(Path(__file__)))
    validate_rust(result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--worker', help=argparse.SUPPRESS)
    mode.add_argument('--audit', type=Path)
    args = parser.parse_args()
    work = args.work.resolve()
    if args.worker:
        worker(binaries(work)[0], args.worker)
    elif args.audit:
        expected = json.loads(args.audit.read_bytes())
        require(report(work, expected['source_commit']) == expected, 'padding report differs from raw evidence')
        print('Two padding regression runs reconstructed.')
    else:
        commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        capture_runtime_source(ROOT, commit)
        require(not subprocess.check_output(['git', 'status', '--porcelain', '--', __file__], cwd=ROOT),
                'commit the padding collector before capture')
        capture(work)
        result = report(work, commit)
        (work / 'report.json').write_text(json.dumps(result, indent=2) + '\n')
        print(work / 'report.json')
