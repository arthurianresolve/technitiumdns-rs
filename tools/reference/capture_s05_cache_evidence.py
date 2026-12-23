"""Collect paired stock and cache-observer replays without changing frozen expectations."""

import argparse
import copy
import hashlib
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys

from compare_policy_lists import require
from observe_s05_cache import POOL, PROBE, overlay, sha, validate_snapshots
from runtime_source import capture_runtime_source


ROOT = Path(__file__).resolve().parents[2]
SUITES = (
    'ecs_private', 'ecs_benchmark_source', 'ecs_benchmark_distinct',
    'ecs_v6_cap', 'view_atomic', 'cname_negative', 'udp_late', 'tc_incomplete',
    'stale_zero_ttl', 'ecs_stale_zero_ttl', 'stale_cname_scope', 'stale_broad_fallback',
)
PARENTS = (
    'TDNS_ECS_PARENT_NETNS', 'TDNS_VIEW_PARENT_NETNS', 'TDNS_CNAME_PARENT_NETNS',
    'TDNS_LATE_PARENT_NETNS', 'TDNS_TC_PARENT_NETNS', 'TDNS_STALE_PARENT_NETNS',
    'TDNS_SCOPED_PARENT_NETNS', 'TDNS_STALE_CNAME_PARENT_NETNS', 'TDNS_BROAD_PARENT_NETNS',
)


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def validate_wire(suite, report):
    module = importlib.import_module('replay_native_' + suite)
    # Each existing validator checks the independently frozen fixture and its controls.
    module.validate_report(report)


def same_outcomes(a, b, path=''):
    if isinstance(a, dict):
        require(type(b) is dict and a.keys() == b.keys(), 'wire report fields differ ' + path)
        for key in a:
            if key in ('process_id', 'process_ids', 'provenance'):
                continue
            same_outcomes(a[key], b[key], path + '/' + key)
    elif isinstance(a, list):
        require(type(b) is list and len(a) == len(b), 'wire report count differs ' + path)
        for index, (left, right) in enumerate(zip(a, b, strict=True)):
            same_outcomes(left, right, path + '/' + str(index))
    elif path.endswith('/ttl') and type(a) is int and type(b) is int and min(a, b) > 0:
        require(abs(a - b) <= 2, 'stock and observer TTL differ ' + path)
    else:
        require(a == b, 'stock and observer outcomes differ ' + path)


def run(suite, binary, log, snapshots, temp):
    snapshots.unlink(missing_ok=True)
    (ROOT / '.reference' / ('native-' + suite.replace('_', '-') + '-runs')).mkdir(
        parents=True, exist_ok=True)
    environment = dict(os.environ, TMPDIR=str(temp),
                       TDNS_SYNTHETIC_CACHE_OBSERVATIONS=str(snapshots),
                       TDNS_STALE_CNAME_PHASE='post_fix')
    environment.update(dict.fromkeys(PARENTS, os.readlink('/proc/self/ns/net')))
    preparation = []
    if suite in ('ecs_benchmark_source', 'ecs_benchmark_distinct'):
        preparation = ['ip link set lo up'] + [
            'ip address add ' + address + '/32 dev lo'
            for address in ('198.18.0.31', '198.18.0.32', '198.19.0.33')]
    command = ['unshare', '--user', '--map-root-user', '--net', '--',
               'sh', '-ec', '\n'.join(preparation + ['exec "$@"']), 's05-cache',
               sys.executable, '-B', 'tools/reference/replay_native_' + suite + '.py',
               str(binary)]
    with log.open('w') as error:
        output = subprocess.check_output(command, cwd=ROOT, env=environment,
                                         stderr=error, timeout=180, text=True)
    report_path = Path(output.strip().splitlines()[-1])
    require(report_path.is_relative_to(ROOT / '.reference'), 'unexpected replay output path')
    report = json.loads(report_path.read_bytes())
    validate_wire(suite, report)
    rows = ([json.loads(line) for line in snapshots.read_text().splitlines()]
            if snapshots.exists() else [])
    return dict(report=report, snapshots=rows, log_sha256=sha(log),
                report_sha256=sha(report_path), command=command[1:])


def controls(rows):
    def reject(change):
        changed = copy.deepcopy(rows)
        change(changed)
        try:
            validate_snapshots(changed)
        except ValueError:
            return
        raise ValueError('cache observation control accepted')
    reject(lambda rows: rows.clear())
    reject(lambda rows: rows[0].update(truncated=True))
    reject(lambda rows: rows[0].update(bytes=rows[0]['bytes'] + 1))
    reject(lambda rows: rows[0].update(scope_count=rows[0]['scope_count'] + 1))
    reject(lambda rows: rows[0].update(entry_count=rows[0]['entry_count'] + 1))
    return ['missing observations', 'truncated observation', 'byte accounting',
            'scope index', 'entry count']


def capture(args):
    commit = git('rev-parse', 'HEAD')
    runtime = capture_runtime_source(ROOT, commit)
    expected = overlay((ROOT / POOL).read_text(), (ROOT / PROBE).read_text()).encode()
    require((args.observer_source / POOL).read_bytes() == expected,
            'observer differs from the declared overlay')
    require(sha(args.stock) != sha(args.observer), 'observer substituted for stock')
    args.output.mkdir(parents=True, exist_ok=True)
    temp = args.output / 'tmp'
    temp.mkdir(exist_ok=True)
    for suite in args.suite or SUITES:
        destination = args.output / (suite + '.json')
        if destination.exists():
            continue
        print('Capturing ' + suite, flush=True)
        runs = []
        for variant in ('stock', 'observer'):
            binary = getattr(args, variant)
            for repeat in ('a', 'b'):
                prefix = args.output / (suite + '-' + variant + '-' + repeat)
                observed = run(suite, binary, prefix.with_suffix('.log'),
                               prefix.with_suffix('.jsonl'), temp)
                observed.update(variant=variant, repeat=repeat, binary_sha256=sha(binary))
                if variant == 'observer':
                    validate_snapshots(observed['snapshots'])
                else:
                    require(not observed['snapshots'], 'stock emitted cache observations')
                runs.append(observed)
        for observed in runs[1:]:
            same_outcomes(runs[0]['report'], observed['report'])
        controls_rejected = controls(runs[2]['snapshots'])
        record = dict(schema=1, suite=suite, source_commit=commit, runtime_source=runtime,
                      observer_source_sha256=hashlib.sha256(expected).hexdigest(),
                      collector_sha256=sha(Path(__file__)), probe_sha256=sha(ROOT / PROBE),
                      rustc=subprocess.check_output(['rustc', '+1.99.1', '--version'], text=True).strip(),
                      target='x86_64-unknown-linux-gnu', features='default',
                      runs=runs, controls_rejected=controls_rejected)
        destination.write_text(json.dumps(record, indent=2) + '\n')
        print('Verified ' + suite, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock', required=True, type=Path)
    parser.add_argument('--observer', required=True, type=Path)
    parser.add_argument('--observer-source', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--suite', choices=SUITES, action='append')
    capture(parser.parse_args())


if __name__ == '__main__':
    main()
