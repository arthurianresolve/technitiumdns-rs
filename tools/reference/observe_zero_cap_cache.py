#!/usr/bin/env python3
"""Replay Q043 cap-zero traffic and inspect publication and warm selection."""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from compare_policy_lists import require
from compare_resolver_stale import check_record
import replay_native_ecs_cap_zero as replay
from runtime_source import capture_runtime_source, validate_runtime_source


ROOT = replay.ROOT
TOOLS = Path('tools/reference')
POOL = Path('crates/tdns-resolver/src/pool.rs')
PROBE = TOOLS / 'zero_cap_cache_observer.rs'
MARKER = 'synthetic-zero-cap-cache '
VARIANTS = ('stock', 'stock', 'observer', 'observer')


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def overlay(source, probe):
    publication = '            sender.send_replace(Some(result));'
    warm = '                return Ok(hit);'
    require(source.count(publication) == source.count(warm) == 1
            and f'            state.flights.remove(&self.key);\n{publication}' in source,
            'zero-cap cache observer anchors changed')
    source = source.replace(publication, '''            let snapshot =
                observe_zero_cap_cache(&state, &self.key, &self.key, "publish");
            sender.send_replace(Some(result));
            drop(state);
            if let Some(snapshot) = snapshot {
                eprintln!("synthetic-zero-cap-cache {snapshot}");
            }''').replace(warm, '''                let snapshot = observe_zero_cap_cache(&state, &key, &selected, "warm");
                drop(state);
                if let Some(snapshot) = snapshot {
                    eprintln!("synthetic-zero-cap-cache {snapshot}");
                }
                return Ok(hit);''')
    return source + '\n' + probe


def check_snapshots(rows, pids, inputs):
    expected = []
    for pid, spec in zip(pids, inputs, strict=True):
        client = spec['scenarios'][0]['client_ecs']
        network = '0.0.0.0/0' if client else None
        for event in ('publish', 'warm'):
            expected.append(dict(
                pid=pid, event=event, name=spec['name'] + '.', route=0, generation=0,
                client_source=client['source'] if client else None, outbound_subnet=network,
                scope_count=int(client is not None), storage_scope=network,
                scope_use='Covering' if client else None, ttl=spec['ttl'], fresh=True,
                retry=False, cache_entries=1, failures=0, flights=0,
            ))
    def by_event(row):
        return row['pid'], row['event']

    check_record(sorted(rows, key=by_event), sorted(expected, key=by_event),
                 'zero-cap cache publication or selected entry')


def check(record):
    commit = record['source_commit']
    require(re.fullmatch('[a-f0-9]{40}', commit) and record['case'] == 'S05-ECS-001'
            and record['tools_tree'] == git('rev-parse', f'{commit}:{TOOLS}'),
            'zero-cap observer source differs')
    runtime = record['runtime_source']
    require(runtime is not None, 'zero-cap runtime source missing')
    validate_runtime_source(runtime, ROOT, commit, require_current=False)
    source, probe = [subprocess.check_output(['git', 'show', f'{commit}:{path}'],
                                            cwd=ROOT, text=True) for path in (POOL, PROBE)]
    expected_overlay = hashlib.sha256(overlay(source, probe).encode()).hexdigest()
    require(record['overlay_sha256'] == expected_overlay, 'zero-cap overlay source differs')

    pids = set()
    binaries = {}
    baseline = record['runs'][0]['report']['result']
    inputs = replay.load_inputs()
    for variant, run in zip(VARIANTS, record['runs'], strict=True):
        report = run['report']
        replay.validate_report(report, require_current=False, expected_do=True)
        build = report['provenance']
        ids = report['process_ids']
        require(run['variant'] == variant and build['source_commit'] == commit
                and pids.isdisjoint(ids), 'zero-cap process or revision differs')
        pids.update(ids)
        binary = build['daemon_executable_sha256']
        require(binaries.setdefault(variant, binary) == binary,
                'zero-cap binary changed across repeats')
        require(report['result'] == baseline, 'zero-cap client or peer outcomes differ')
        rows = run['snapshots']
        if variant == 'stock':
            require(rows == [], 'stock daemon emitted zero-cap observer output')
        else:
            check_snapshots(rows, ids, inputs)
    require(binaries['stock'] != binaries['observer'], 'stock daemon substituted for observer')


def controls(record):
    def reject(expected, mutate):
        broken = copy.deepcopy(record)
        mutate(broken)
        try:
            check(broken)
        except ValueError as error:
            require(expected in str(error), f'zero-cap control rejected for wrong reason: {error}')
        else:
            raise ValueError(f'zero-cap control accepted: {expected}')

    def warm_scope(broken):
        row = next(row for row in broken['runs'][2]['snapshots']
                   if row['event'] == 'warm' and row['storage_scope'] == '0.0.0.0/0')
        row['scope_use'] = 'ExactSource(0)'

    def reuse_pid(broken):
        broken['runs'][3]['report']['process_ids'][0] = broken['runs'][0]['report']['process_ids'][0]

    reject('publication or selected entry', warm_scope)
    reject('publication or selected entry', lambda bad: bad['runs'][2]['snapshots'].pop())
    reject('process or revision differs', reuse_pid)
    reject('overlay source differs', lambda bad: bad.update(overlay_sha256='0' * 64))


def capture():
    commit, _ = replay.check_committed_sources()
    runtime = capture_runtime_source(ROOT, commit)
    require(not git('status', '--porcelain', '--untracked-files=all', '--', str(TOOLS)),
            'commit zero-cap replay tools before measuring')
    directory = ROOT / '.reference/zero-cap-cache'
    directory.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='capture.', dir=directory))
    print(f'Build and capture logs in {work}', file=sys.stderr, flush=True)
    src = work / 'source'
    scratch = work / 'tmp'
    scratch.mkdir()
    git('worktree', 'add', '--quiet', '--detach', str(src), commit)
    try:
        env = dict(os.environ, CARGO_TARGET_DIR=str(work / 'target'), CARGO_INCREMENTAL='0',
                   CARGO_PROFILE_DEV_DEBUG='0', TDNS_ECS_PARENT_NETNS=os.readlink('/proc/self/ns/net'),
                   TMPDIR=str(scratch))
        runs = []
        for variant in ('stock', 'observer'):
            if variant == 'observer':
                pool = src / POOL
                pool.write_text(overlay(pool.read_text(), (src / PROBE).read_text()))
            with (work / f'{variant}-build.log').open('w') as log:
                subprocess.run(['cargo', '+1.99.1', 'build', '--locked', '--offline', '-p', 'tdnsd'],
                               cwd=src, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
            binary = work / 'target/debug/tdnsd'
            digest = replay.sha(binary)
            for repeat in ('a', 'b'):
                log = work / f'{variant}-{repeat}.log'
                with log.open('w') as stderr:
                    path = subprocess.check_output(
                        ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B',
                         str(ROOT / TOOLS / 'replay_native_ecs_cap_zero.py'), str(binary)],
                        cwd=ROOT, env=env, stderr=stderr, timeout=60, text=True).strip()
                report = json.loads(Path(path).read_bytes())
                require(report['provenance']['daemon_executable_sha256'] == digest == replay.sha(binary),
                        'zero-cap daemon changed during capture')
                rows = [json.loads(line[len(MARKER):]) for line in log.read_text().splitlines()
                        if line.startswith(MARKER)]
                runs.append(dict(variant=variant, report=report, snapshots=rows))
        record = dict(case='S05-ECS-001', source_commit=commit, runtime_source=runtime,
                      tools_tree=git('rev-parse', f'{commit}:{TOOLS}'),
                      overlay_sha256=replay.sha(src / POOL), runs=runs)
        check(record)
        controls(record)
        path = work / f'resolver-ecs-cap-zero-cache-{commit[:7]}.json'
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
        record = json.loads(args.verify.read_bytes())
        check(record)
        controls(record)
        print('Q043 zero-cap cache evidence verified offline.')
