"""Collect paired stock and cache-observer replays without changing frozen expectations."""

import argparse
import copy
from collections import Counter
import hashlib
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys

from compare_policy_lists import require
from observe_s05_cache import POOL, PROBE, overlay, sha, validate_snapshots
from runtime_source import capture_runtime_source, validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
SUITES = (
    'explicit_0net', 'ecs_private', 'ecs_benchmark_source', 'ecs_benchmark_distinct',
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


def validate_wire(suite, report, *, current=True):
    module = importlib.import_module('replay_native_' + suite)
    # Each existing validator checks the independently frozen fixture and its controls.
    options = {'current' if suite == 'udp_late' else 'require_current': current}
    if suite in ('ecs_benchmark_source', 'ecs_benchmark_distinct'):
        options['expected_do'] = True
    module.validate_report(report, **options)


def validate_suite(suite, rows, report):
    validate_snapshots(rows)
    expected = {
        'explicit_0net': (1, 1),
        'ecs_private': (3, 3), 'ecs_benchmark_source': (1, 2),
        'ecs_benchmark_distinct': (1, 2), 'ecs_v6_cap': (1, 1),
        'view_atomic': (6, 6), 'cname_negative': (2, 2),
        'udp_late': (2, 2), 'tc_incomplete': (1, 1),
        'stale_zero_ttl': (3, 0), 'ecs_stale_zero_ttl': (4, 1),
        'stale_cname_scope': (3, 0), 'stale_broad_fallback': (5, 0),
    }
    publications, reads = expected[suite]
    require(Counter(row['event'] for row in rows) ==
            Counter(dict(publish=publications, warm=reads)),
            'cache observation event coverage differs')
    pids = report.get('process_ids', [report.get('process_id')])
    require(set(pids) == {row['pid'] for row in rows}, 'cache observation process differs')
    for row in rows:
        require(row['failure_count'] == 0, 'successful schedule retained a cached failure')
        if row['event'] == 'warm':
            selected, = [entry for entry in row['entries'] if entry['selected']]
            require(selected['route'] == row['route'] and
                    selected['generation'] == row['generation'], 'selected view differs')
    published = [row for row in rows if row['event'] == 'publish']
    if suite in ('explicit_0net', 'ecs_private', 'ecs_benchmark_source', 'ecs_benchmark_distinct'):
        require(all(entry['ecs'] is None and entry['network'] is None
                    for row in rows for entry in row['entries']),
                'special-use client produced a scoped cache entry')
    if suite == 'view_atomic':
        require(all({entry['route'] for entry in row['entries']} == {0, 1}
                    and row['entry_count'] == 2 for row in rows if row['event'] == 'warm'),
                'view replacement lost or merged a cache entry')
    if suite == 'ecs_v6_cap':
        for row in rows:
            entry, = row['entries']
            require(entry['client_source'] == 64 and
                    entry['ecs'] == entry['network'] == '2001:db8:1:100::/56' and
                    entry['answer_scope'] == 'Some(Reported(128))',
                    'IPv6 cap or peer-reported scope changed')
    if suite in ('stale_zero_ttl', 'stale_cname_scope'):
        require([row['entry_count'] for row in published] == [1, 0, 1],
                'TTL-zero refresh retained contradictory cache state')
    if suite == 'ecs_stale_zero_ttl':
        require({entry['network'] for entry in published[2]['entries']} == {'198.51.101.0/24'},
                'TTL-zero scoped refresh removed disjoint data or retained old data')
    if suite == 'stale_broad_fallback':
        require(published[2]['entries'] == [] and published[-1]['entry_count'] == 2,
                'TTL-zero broad refresh failed to invalidate and repopulate scopes')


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
                    validate_suite(suite, observed['snapshots'], observed['report'])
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


def validate_record(record):
    suite, commit = record['suite'], record['source_commit']
    require(record['schema'] == 1 and suite in SUITES, 'unknown cache evidence schema or suite')
    validate_runtime_source(record['runtime_source'], ROOT, commit)
    def historical(path):
        return subprocess.check_output(['git', 'show', commit + ':' + str(path)], cwd=ROOT)
    replay = Path('tools/reference/replay_native_' + suite + '.py')
    require(sha(ROOT / replay) == hashlib.sha256(historical(replay)).hexdigest(),
            'cache replay implementation changed since capture')
    expected = overlay(historical(POOL).decode(), historical(PROBE).decode()).encode()
    require(record['observer_source_sha256'] == hashlib.sha256(expected).hexdigest() and
            record['probe_sha256'] == hashlib.sha256(historical(PROBE)).hexdigest() and
            record['collector_sha256'] == hashlib.sha256(historical(Path(__file__).relative_to(ROOT))).hexdigest(),
            'cache observation source binding differs')
    require(record['features'] == 'default' and record['target'] == 'x86_64-unknown-linux-gnu'
            and record['rustc'].startswith('rustc 1.99.1 '), 'cache build configuration differs')
    require(len(record['runs']) == 4, 'cache replay run missing')
    pids, binaries = set(), {}
    for run, variant, repeat in zip(record['runs'], ('stock', 'stock', 'observer', 'observer'),
                                    ('a', 'b', 'a', 'b'), strict=True):
        require((run['variant'], run['repeat']) == (variant, repeat), 'cache replay role differs')
        report = run['report']
        require(report['provenance']['source_commit'] == commit and
                report['provenance']['daemon_executable_sha256'] == run['binary_sha256'],
                'cache replay binary or source differs')
        validate_wire(suite, report, current=False)
        same_outcomes(record['runs'][0]['report'], report)
        ids = report.get('process_ids', [report.get('process_id')])
        require(all(type(pid) is int and pid > 0 for pid in ids) and len(ids) == len(set(ids))
                and pids.isdisjoint(ids), 'cache replay process reused')
        pids.update(ids)
        require(binaries.setdefault(variant, run['binary_sha256']) == run['binary_sha256'],
                'cache replay executable changed')
        if variant == 'stock':
            require(run['snapshots'] == [], 'stock emitted cache observations')
        else:
            validate_suite(suite, run['snapshots'], report)
    require(binaries['stock'] != binaries['observer'], 'observer substituted for stock')
    require(record['controls_rejected'] == controls(record['runs'][2]['snapshots']),
            'cache controls differ')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock', type=Path)
    parser.add_argument('--observer', type=Path)
    parser.add_argument('--observer-source', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--suite', choices=SUITES, action='append')
    parser.add_argument('--verify', type=Path)
    args = parser.parse_args()
    if args.verify:
        require(not any((args.stock, args.observer, args.observer_source, args.output, args.suite)),
                'choose capture or offline validation')
        validate_record(json.loads(args.verify.read_bytes()))
        print('Paired S05 cache evidence verified.')
    else:
        require(all((args.stock, args.observer, args.observer_source, args.output)),
                'capture needs both binaries, the disposable source and an output directory')
        capture(args)


if __name__ == '__main__':
    main()
