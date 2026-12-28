"""Capture library caller attachment without changing production Rust sources."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from capture_process import run_trial
from committed_sources import source_digests
from compare_policy_lists import require
from runtime_source import capture_runtime_source, validate_runtime_source

ROOT = Path(__file__).resolve().parents[2]
INPUT = 'evidence/s05/native-waiter-lifecycle/inputs.json'
PROBE = 'tools/reference/waiter_lifecycle_probe.rs'
TESTS = 'crates/tdns-resolver/src/pool/tests.rs'
POOL = 'crates/tdns-resolver/src/pool.rs'
SELF = 'tools/reference/native_waiter_lifecycle.py'
SOURCES = (INPUT, PROBE, SELF, 'tools/reference/verify_native_waiter_lifecycle.py',
           'tools/reference/capture_process.py', 'tools/reference/runtime_source.py',
           'tools/reference/compare_policy_lists.py')
PREFIX = 'synthetic-waiter-lifecycle '
TEST = 'native::pool::tests::lifecycle_campaign::observe'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def spec():
    return json.loads((ROOT / INPUT).read_bytes())


def profiles():
    data = spec()
    return [('observer', mode, repeat) for mode in [*[f'capacity-{n}' for n in data['capacity_limits']], 'deadlines']
            for repeat in data['repeats']] + [(role, mode, repeat) for mode in data['controls']
            for repeat in data['repeats'] for role in ('stock', 'observer')]


def overlay_pool(text):
    edits = (
        ('struct Flight {\n', 'struct Flight {\n    #[cfg(test)]\n    lifecycle_sender: watch::Sender<Option<Result<Arc<Answer>, Failure>>>,\n'),
        ('        let mut owner = Owner {', '        #[cfg(test)]\n        let lifecycle_sender = sender.clone();\n        let mut owner = Owner {'),
        ('            Flight {\n', '            Flight {\n                #[cfg(test)]\n                lifecycle_sender,\n'),
    )
    for before, after in edits:
        require(text.count(before) == 1, 'native waiter observer anchor changed')
        text = text.replace(before, after)
    return text


def overlay_tests(original, probe):
    """Supply the observer-only sender in the synthetic poisoned-flight test."""
    if b'fn q046_pool_drop_aborts_flights_after_state_poison()' in original:
        anchor = b'        Flight {\n            result,\n            task: task.abort_handle(),'
        require(original.count(anchor) == 1, 'poisoned-flight test observer anchor changed')
        original = original.replace(anchor, anchor + b'\n            lifecycle_sender: _sender,')
    return original + b'\n' + probe


def source(commit, require_current=True):
    """Hash the probe recipe before applying the test overlay. Archives use their own revision."""
    hashes = source_digests(ROOT, commit, SOURCES)
    if require_current:
        for path, digest in hashes.items():
            require(digest == sha(ROOT / path), 'uncommitted waiter campaign source: ' + path)
    return hashes


def prepare(work, target):
    commit = git('rev-parse', 'HEAD')
    inputs = source(commit)
    runtime = capture_runtime_source(ROOT, commit)
    checkout = work / 'checkout'
    subprocess.run(['git', 'worktree', 'add', '--detach', str(checkout), commit], cwd=ROOT, check=True,
                   stdout=subprocess.DEVNULL)
    command = ['cargo', '+1.99.1', 'test', '-p', 'tdns-resolver', '--lib', '--locked', '--offline',
               '--no-run', '--message-format=json']
    environment = os.environ | dict(CARGO_TARGET_DIR=str(target), CARGO_PROFILE_DEV_DEBUG='0',
                                    CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='4')
    variants = {}
    for role in ('stock', 'observer'):
        if role == 'observer':
            (checkout / TESTS).write_bytes(overlay_tests((checkout / TESTS).read_bytes(), (ROOT / PROBE).read_bytes()))
            (checkout / POOL).write_text(overlay_pool((checkout / POOL).read_text()))
        changed = subprocess.check_output(['git', 'diff', '--name-only'], cwd=checkout, text=True).splitlines()
        require(changed == ([] if role == 'stock' else [POOL, TESTS]), 'native waiter build overlay scope differs')
        log, artifacts = work / f'build-{role}.log', work / f'build-{role}.jsonl'
        with artifacts.open('w') as output, log.open('w') as errors:
            subprocess.run(command, cwd=checkout, env=environment, stdout=output, stderr=errors, check=True)
        messages = [json.loads(line) for line in artifacts.read_text().splitlines()]
        binaries = [Path(row['executable']) for row in messages if row.get('reason') == 'compiler-artifact' and
                    row['target']['name'] == 'tdns_resolver' and row.get('executable') is not None]
        require(len(binaries) == 1, 'ambiguous waiter test executable')
        binary = work / f'{role}-tests'
        shutil.copy2(binaries[0], binary)
        listed = subprocess.check_output([str(binary), '--list'], text=True).splitlines()
        names = [f'native::pool::tests::{name}: test' for name in spec()['controls']]
        if role == 'observer':
            names.append(TEST + ': test')
        require(all(listed.count(name) == 1 for name in names), 'native waiter test not compiled exactly once')
        require(subprocess.check_output(['git', 'diff', '--name-only'], cwd=checkout, text=True).splitlines() == changed,
                'native waiter build changed its inputs')
        variants[role] = dict(binary_sha256=sha(binary), test_source_sha256=sha(checkout / TESTS),
                              pool_source_sha256=sha(checkout / POOL), build_log_sha256=sha(log),
                              build_artifacts_sha256=sha(artifacts))
    record = dict(schema=1, source_commit=commit, source_sha256=inputs, runtime_source=runtime,
                  variants=variants,
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '--version'], text=True).strip(),
                  cargo=subprocess.check_output(['cargo', '+1.99.1', '--version'], text=True).strip(),
                  command=command, profile='test', features=[],
                  environment={key: environment[key] for key in ('CARGO_PROFILE_DEV_DEBUG', 'CARGO_INCREMENTAL', 'CARGO_BUILD_JOBS')})
    (work / 'build-record.json').write_text(json.dumps(record, indent=2) + '\n')


def worker(binary, mode):
    parent = os.environ['TDNS_WAITER_PARENT_NETNS']
    require(os.readlink('/proc/self/ns/net') != parent, 'waiter process not isolated')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link'], text=True))
    require([row['ifname'] for row in links] == ['lo'], 'waiter network has external interfaces')
    for family in ('-4', '-6'):
        require(json.loads(subprocess.check_output(['ip', '-j', family, 'route'], text=True)) == [],
                'waiter namespace has external routes')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    print('synthetic-waiter-process ' + json.dumps(dict(pid=os.getpid(), isolated_loopback=True, mode=mode)), flush=True)
    environment = os.environ | dict(TDNS_WAITER_INPUTS=json.dumps(spec()), TDNS_WAITER_MODE=mode)
    test = TEST if mode.startswith('capacity-') or mode == 'deadlines' else 'native::pool::tests::' + mode
    os.execve(binary, [str(binary), test, '--exact', '--nocapture', '--quiet', '--test-threads=1'], environment)


def collect(work):
    build = json.loads((work / 'build-record.json').read_bytes())
    require(source(build['source_commit']) == build['source_sha256'], 'waiter producer changed')
    validate_runtime_source(build['runtime_source'], ROOT, build['source_commit'])
    for role, variant in build['variants'].items():
        require(sha(work / f'{role}-tests') == variant['binary_sha256'], 'waiter executable changed')
    rows = []
    for role, mode, repeat in profiles():
        binary = work / f'{role}-tests'
        path = work / f'{role}-{mode.replace("::", "-")}-{repeat}.log'
        require(not path.exists(), 'do not overwrite an existing waiter trial')
        environment = os.environ.copy()
        os.environ['TDNS_WAITER_PARENT_NETNS'] = os.readlink('/proc/self/ns/net')
        try:
            run_trial(['unshare', '-Urn', sys.executable, '-B', str(ROOT / SELF), '--worker', str(binary), mode],
                      cwd=ROOT, log=path, timeout=20)
        finally:
            if 'TDNS_WAITER_PARENT_NETNS' in environment:
                os.environ['TDNS_WAITER_PARENT_NETNS'] = environment['TDNS_WAITER_PARENT_NETNS']
            else:
                os.environ.pop('TDNS_WAITER_PARENT_NETNS', None)
        log = path.read_text()
        process, = [json.loads(line.removeprefix('synthetic-waiter-process ')) for line in log.splitlines()
                    if line.startswith('synthetic-waiter-process ')]
        require('test result: ok. 1 passed; 0 failed;' in log, 'waiter test not executed or failed')
        observations = [json.loads(line[len(PREFIX):]) for line in log.splitlines() if line.startswith(PREFIX)]
        rows.append(dict(role=role, mode=mode, repeat=repeat, process=process, log_sha256=sha(path),
                         exit_code=0, tests_passed=1, observations=observations))
    for role, variant in build['variants'].items():
        require(sha(work / f'{role}-tests') == variant['binary_sha256'], 'waiter executable changed during capture')
    result = dict(schema=1, case=spec()['case'], schedule=spec()['schedule'], build=build, results=rows,
                  scope='default Linux library test configuration; synthetic loopback peers; no daemon socket or release coverage credit')
    from verify_native_waiter_lifecycle import validate
    validate(result)
    (work / 'report.json').write_text(json.dumps(result, separators=(',', ':')) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', type=Path)
    parser.add_argument('--target', type=Path)
    parser.add_argument('--collect', type=Path)
    parser.add_argument('--worker', nargs=2)
    args = parser.parse_args()
    if args.worker:
        worker(Path(args.worker[0]), args.worker[1])
    elif args.prepare is not None:
        require(args.target is not None, 'supply a separate target directory')
        args.prepare.mkdir(parents=True, exist_ok=True)
        prepare(args.prepare.resolve(), args.target.resolve())
    else:
        require(args.collect is not None, 'select preparation or capture')
        collect(args.collect.resolve())


if __name__ == '__main__':
    main()
