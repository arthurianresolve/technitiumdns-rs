"""Reproduce Q043 private-source UDP cache publications alongside the stock wire replay."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import replay_native_ecs_private as replay
from compare_policy_lists import require
from observe_cache import MARKER, POOL, PROBE, instrumented_source
from runtime_source import capture_runtime_source, validate_runtime_source


ROOT = replay.ROOT
TOOLS = Path('tools/reference')
VARIANTS = ('stock', 'stock', 'observer', 'observer')


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def check(record):
    commit = record['source_commit']
    require(re.fullmatch('[a-f0-9]{40}', commit) and record['case'] == 'S05-ECS-001'
            and record['tools_tree'] == git('rev-parse', f'{commit}:{TOOLS}'),
            'private ECS capture source differs')
    require(record['runtime_source'] is not None, 'private ECS runtime source missing')
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=False)
    source, probe = [subprocess.check_output(['git', 'show', f'{commit}:{p}'], cwd=ROOT).decode()
                     for p in (POOL, TOOLS / PROBE.name)]
    require(hashlib.sha256(instrumented_source(source, probe, identify_process=True).encode()).hexdigest() == record['overlay_sha256'],
            'private ECS observer source differs')
    pids = set()
    binaries = {}
    baseline = record['runs'][0]['report']
    for variant, run in zip(VARIANTS, record['runs'], strict=True):
        report = run['report']
        replay.validate_report(report, require_current=False)
        build = report['provenance']
        ids = report['process_ids']
        require(run['variant'] == variant and build['source_commit'] == commit
                and all(type(pid) is int and pid > 0 for pid in ids)
                and len(set(ids)) == len(ids) == 3 and pids.isdisjoint(ids),
                'private ECS process or revision differs')
        pids.update(ids)
        binary = build['daemon_executable_sha256']
        require(binaries.setdefault(variant, binary) == binary, 'private ECS binary changed across repeats')
        require(report['results'] == baseline['results'], 'private ECS client or peer outcomes differ')
        publications = run['publications']
        if variant == 'stock':
            require(publications == [], 'stock daemon emitted observer output')
            continue
        require([entry['pid'] for entry in publications] == ids, 'private ECS publication count or process differs')
        for entry in publications:
            cache = entry['cache']
            require(type(cache['route']) is int and cache['route'] == 0
                    and type(cache['generation']) is int and cache['generation'] == 0
                    and cache['name'] == 'lab.example.com.' and cache['exact'] is True
                    and cache['source'] is None and cache['outbound'] is None and cache['entries'] == []
                    and cache['flight'] is False and cache['failure'] is False,
                    'private ECS unscoped publication differs')
    require(binaries['stock'] != binaries['observer'], 'stock daemon substituted for observer')


def capture():
    commit = replay.check_committed_sources()
    runtime = capture_runtime_source(ROOT, commit)
    require(not git('status', '--porcelain', '--untracked-files=all', '--', str(TOOLS)),
            'commit replay tools before measuring')
    directory = ROOT / '.reference/private-ecs-cache'
    directory.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='capture.', dir=directory))
    print(f'Build and capture logs in {work}', file=sys.stderr, flush=True)
    src = work / 'source'
    git('worktree', 'add', '--quiet', '--detach', str(src), commit)
    try:
        # Keep the instrumented build out of the regular Cargo target directory.
        env = dict(os.environ, CARGO_TARGET_DIR=str(work / 'target'), CARGO_INCREMENTAL='0',
                   CARGO_PROFILE_DEV_DEBUG='0', TDNS_ECS_PARENT_NETNS=os.readlink('/proc/self/ns/net'))
        runs = []
        for variant in ('stock', 'observer'):
            if variant == 'observer':
                pool = src / POOL
                pool.write_text(instrumented_source(pool.read_text(), (src / TOOLS / PROBE.name).read_text(),
                                                    identify_process=True))
            with (work / f'{variant}-build.log').open('w') as log:
                subprocess.run(['cargo', '+1.99.1', 'build', '--locked', '--offline', '-p', 'tdnsd'],
                               cwd=src, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
            binary = work / 'target/debug/tdnsd'
            digest = replay.sha(binary)
            for repeat in ('a', 'b'):
                log = work / f'{variant}-{repeat}.log'
                with log.open('w') as stderr:
                    report_path = subprocess.check_output(
                        ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B',
                         str(ROOT / TOOLS / 'replay_native_ecs_private.py'), str(binary)],
                        cwd=ROOT, env=env, stderr=stderr, timeout=60, text=True).strip()
                report = json.loads(Path(report_path).read_bytes())
                require(report['provenance']['daemon_executable_sha256'] == digest == replay.sha(binary),
                        'private ECS daemon changed during capture')
                publications = []
                for line in log.read_text().splitlines():
                    if line.startswith(MARKER):
                        pid, value = line[len(MARKER):].split(' ', 1)
                        publications.append(dict(pid=int(pid), cache=json.loads(value)))
                runs.append(dict(variant=variant, report=report, publications=publications))
        record = dict(case='S05-ECS-001', source_commit=commit, runtime_source=runtime,
                      tools_tree=git('rev-parse', f'{commit}:{TOOLS}'), overlay_sha256=replay.sha(src / POOL),
                      runs=runs)
        check(record)
        path = work / f'resolver-ecs-private-publication-{commit[:7]}.json'
        path.write_text(json.dumps(record, indent=2) + '\n')
        print(path)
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
        check(json.loads(args.verify.read_bytes()))
