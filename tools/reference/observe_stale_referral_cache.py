#!/usr/bin/env python3
"""Instrument a disposable daemon build to observe stale-referral cache state."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess

from compare_policy_lists import require
from compare_resolver_stale import check_record
from replay_native_stale_referral import compare_independent, validate_report
from runtime_source import capture_runtime_source, validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
POOL = Path('crates/tdns-resolver/src/pool.rs')
PROBE = Path('tools/reference/stale_referral_cache_observer.rs')
CAPTURE = Path('tools/reference/capture_stale_referral_cache.sh')
REPLAY = Path('tools/reference/replay_native_stale_referral.py')
OBSERVER = Path('tools/reference/observe_stale_referral_cache.py')
MARKER = 'synthetic-stale-referral-cache '
READ_MARKER = 'synthetic-stale-referral-read '
ANCHOR = '            state.flights.remove(&self.key);\n            sender.send_replace(Some(result));'
REPLACEMENT = '''            state.flights.remove(&self.key);
            let observation = observe_stale_referral_cache(&state, &self.key, self.limits);
            sender.send_replace(Some(result));
            drop(state);
            if let Some(observation) = observation {
                eprintln!("synthetic-stale-referral-cache {observation}");
            }'''
READ_HIT = 'entry.hit(limits)'
READ_ANCHORS = {
    'retry-hit': '''            if let Some(entry) = stale
                && (entry.backoff().is_some() || failure.is_some())
            {
                return Ok(entry.hit(limits));
            }''',
    'refresh-fallback': '''                    if let Some(selected) = state.selected_key(&key, address, limits, false)
                        && let Some(entry) = state.cache.get(&selected)
                    {
                        return Ok(entry.hit(limits));
                    }''',
}
READ_PROBE = '''
fn observe_stale_referral_read(
    state: &State,
    key: &Key,
    limits: Limits,
    hit: &Hit,
    stage: &str,
) {
    if let Some(mut observation) = observe_stale_referral_cache(state, key, limits) {
        observation["stage"] = serde_json::json!(stage);
        observation["served_ttl"] = serde_json::json!(hit.stale_ttl);
        observation["cached"] = serde_json::json!(hit.cached);
        observation["selected_entry_matches"] = serde_json::json!(
            state.cache.iter().any(|(candidate, cached)| {
                State::base(candidate) == State::base(key)
                    && Arc::ptr_eq(&cached.answer, &hit.answer)
            })
        );
        eprintln!("synthetic-stale-referral-read {observation}");
    }
}
'''
SOURCES = (POOL, PROBE, CAPTURE, REPLAY, OBSERVER)
CONTROLS = (
    'publication count changed',
    'prime cache state changed',
    'stale retry state changed',
    'flight accounting changed',
    'wire result changed',
    'process identity reused',
)
READ_CONTROLS = (
    'cached read missing or reordered',
    'cached read retained entry changed',
    'cached read retry state changed',
    'cached read flight accounting changed',
    'cached read selected generation changed',
    'cached read process identity changed',
    'cached read client TTL changed',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def instrumented_source(stock, probe, *, observe_reads=False, archived_hit=False):
    source = stock.decode()
    require(source.count(ANCHOR) == 1, 'stale-referral publication point changed')
    source = source.replace(ANCHOR, REPLACEMENT)
    if observe_reads:
        # Reconstruct pre-stale_reply_ttl overlays only for pinned archive records.
        hit = 'entry.hit()' if archived_hit else READ_HIT
        for stage, anchor in READ_ANCHORS.items():
            anchor = anchor.replace(READ_HIT, hit)
            require(source.count(anchor) == 1, f'stale-referral {stage} point changed')
            statement = f'return Ok({hit});'
            require(anchor.count(statement) == 1, f'stale-referral {stage} return changed')
            indentation = anchor.partition(statement)[0].rsplit('\n', 1)[-1]
            replacement = anchor.replace(statement,
                f'let hit = {hit};\n'
                f'{indentation}observe_stale_referral_read(&state, &key, limits, &hit, "{stage}");\n'
                f'{indentation}return Ok(hit);')
            source = source.replace(anchor, replacement)
    return (source + '\n' + probe.decode() + (READ_PROBE if observe_reads else '')).encode()


def instrument(worktree, *, observe_reads=False):
    root = Path(worktree).resolve()
    require(root != ROOT and (root / '.git').exists(),
            'cache observer must instrument a separate Git worktree')
    pool = root / POOL
    pool.write_bytes(instrumented_source(pool.read_bytes(), (ROOT / PROBE).read_bytes(),
                                        observe_reads=observe_reads))
    print(sha(pool))


def snapshots(log, *, marker=MARKER):
    rows = []
    for line in Path(log).read_text().splitlines():
        offset = line.find(marker)
        if offset >= 0:
            rows.append(json.loads(line[offset + len(marker):]))
    return rows


def verify_publication_counts(row, message):
    require(all(type(row[key]) is int for key in
                ('pid', 'entry_count', 'failure_count', 'flight_count', 'order', 'bytes')),
            'noninteger publication field')
    require(row['pid'] > 0 and row['bytes'] > 0
            and row['entry_count'] == row['order'] == len(row['entries']) == 1
            and row['failure_count'] == row['flight_count'] == 0, message)


def verify_rows(rows):
    require(len(rows) == 2, f'{CONTROLS[0]}: got {len(rows)}')
    prime, referral = rows
    verify_publication_counts(prime, 'prime cache state changed')
    verify_publication_counts(referral, 'flight accounting changed')
    require(prime['pid'] == referral['pid'], 'publication process changed')
    prime_entry = prime['entries'][0]
    require(prime_entry['ecs'] is None and prime_entry['need_signatures'] is True
            and prime_entry['signatures_requested'] is True and prime_entry['validating'] is False,
            'unscoped cache entry differs')
    require(type(prime_entry['ttl']) is int and prime_entry['ttl'] == 1
            and prime_entry['fresh'] is True and prime_entry['eligible'] is True
            and prime_entry['stale_allowed'] is True and prime_entry['retry_set'] is False
            and prime_entry['retry_active'] is False,
            'prime cache state changed')
    entry = referral['entries'][0]
    require(type(entry['ttl']) is int and entry['ttl'] == 1 and entry['fresh'] is False
            and entry['eligible'] is True and entry['stale_allowed'] is True
            and entry['retry_set'] is True and entry['retry_active'] is True,
            'stale retry state changed')
    require(type(prime_entry['charge']) is int and prime_entry['charge'] == prime['bytes'],
            'prime cache entry charge differs')
    expected = dict(prime_entry, fresh=False, retry_set=True, retry_active=True)
    check_record(entry, expected, 'retained stale entry or charge')
    require(prime['bytes'] == referral['bytes'], 'cache accounting changed')


def verify_reads(reads, publications, result):
    require(type(reads) is list and [row.get('stage') for row in reads]
            == ['refresh-fallback', 'retry-hit'], READ_CONTROLS[0])
    referral = publications[1]
    for row, phase in zip(reads, ('first', 'next'), strict=True):
        require(row.get('pid') == referral['pid'], READ_CONTROLS[5])
        require(row.get('cached') is True and row.get('selected_entry_matches') is True,
                READ_CONTROLS[4])
        require(type(row.get('served_ttl')) is int
                and row['served_ttl'] == result[phase]['ttl'], READ_CONTROLS[6])
        state = {key: value for key, value in row.items()
                 if key not in ('stage', 'served_ttl', 'cached', 'selected_entry_matches')}
        verify_publication_counts(state, READ_CONTROLS[3])
        require(state['entries'][0].get('retry_set') is True
                and state['entries'][0].get('retry_active') is True, READ_CONTROLS[2])
        check_record(state, referral, READ_CONTROLS[1])


def reject_read_controls(reads, publications, result):
    def reject(label, changed):
        try:
            verify_reads(changed, publications, result)
        except ValueError:
            return
        raise ValueError(f'stale-referral read control accepted: {label}')

    reject(READ_CONTROLS[0], list(reversed(copy.deepcopy(reads))))
    changes = [
        (READ_CONTROLS[1], lambda row: row['entries'][0].update(charge=row['bytes'] + 1)),
        (READ_CONTROLS[2], lambda row: row['entries'][0].update(retry_active=False)),
        (READ_CONTROLS[3], lambda row: row.update(flight_count=1)),
        (READ_CONTROLS[4], lambda row: row.update(selected_entry_matches=False)),
        (READ_CONTROLS[5], lambda row: row.update(pid=row['pid'] + 1)),
        (READ_CONTROLS[6], lambda row: row.update(served_ttl=row['served_ttl'] + 1)),
    ]
    for label, change in changes:
        changed = copy.deepcopy(reads)
        change(changed[1])
        reject(label, changed)


def reject_controls(first, second, first_rows, second_rows):
    mutations = []
    missing = copy.deepcopy(first_rows)
    missing.pop()
    mutations.append((CONTROLS[0], lambda: verify_rows(missing)))
    changed_prime = copy.deepcopy(first_rows)
    changed_prime[0]['entries'][0]['fresh'] = False
    mutations.append((CONTROLS[1], lambda: verify_rows(changed_prime)))
    changed_retry = copy.deepcopy(first_rows)
    changed_retry[1]['entries'][0]['retry_active'] = False
    mutations.append((CONTROLS[2], lambda: verify_rows(changed_retry)))
    changed_flight = copy.deepcopy(first_rows)
    changed_flight[1]['flight_count'] = 1
    mutations.append((CONTROLS[3], lambda: verify_rows(changed_flight)))
    changed_wire = copy.deepcopy(second)
    changed_wire['result']['first']['address'] = '192.0.2.99'
    mutations.append((CONTROLS[4], lambda: validate_report(changed_wire, require_current=False)))
    changed_pid = copy.deepcopy(second)
    changed_pid['process_id'] = first['process_id']
    mutations.append((CONTROLS[5], lambda: require(first['process_id'] != changed_pid['process_id'],
                                                    'process identity reused')))
    for label, check in mutations:
        try:
            check()
        except ValueError:
            continue
        raise ValueError(f'stale-referral cache control accepted: {label}')


def verify(first_report, second_report, first_log, second_log, stock_first, stock_second):
    first = json.loads(Path(first_report).read_bytes())
    second = json.loads(Path(second_report).read_bytes())
    validate_report(first, require_current=True)
    validate_report(second, require_current=True)
    stock = [json.loads(Path(path).read_bytes()) for path in (stock_first, stock_second)]
    require([first['result'], second['result']] == [row['result'] for row in stock],
            'wire result changed')
    require(first['process_id'] != second['process_id'], 'process identity reused')
    first_rows, second_rows = snapshots(first_log), snapshots(second_log)
    verify_rows(first_rows)
    verify_rows(second_rows)
    projection = lambda rows: [{key: value for key, value in row.items() if key != 'pid'}
                               for row in rows]
    require(projection(first_rows) == projection(second_rows),
            'instrumented cache observations differ across processes')
    reject_controls(first, second, first_rows, second_rows)
    return first, second, first_rows, second_rows


def verify_record(record, *, require_current=True, observer_commit=None, report_dir=None):
    commit = record.get('source_commit', '')
    observe_reads = record.get('schema') == 2
    controls = CONTROLS + (READ_CONTROLS if observe_reads else ())
    require(type(record.get('schema')) is int and record['schema'] in (1, 2)
            and record.get('case') == 'S05-STALE-002'
            and type(commit) is str
            and len(commit) == 40
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False, capture_output=True).returncode == 0
            and record.get('controls_rejected') == list(controls)
            and set(record.get('observer_sources_sha256', {})) == {str(path) for path in SOURCES}
            and len(record.get('instrumented_pool_sha256', '')) == 64
            and len(record.get('instrumented_daemon_sha256', '')) == 64
            and record.get('rustc_version', '').startswith('rustc 1.99.1 '),
            'stale-referral cache observer identity or provenance differs')
    try:
        bytes.fromhex(record['instrumented_pool_sha256'])
        bytes.fromhex(record['instrumented_daemon_sha256'])
    except ValueError as error:
        raise ValueError('stale-referral observer digest is not hexadecimal') from error
    validate_runtime_source(record.get('runtime_source'), ROOT, commit,
                            require_current=require_current)
    # The first capture committed its observer separately from the daemon.
    # Check the capture tools from their recorded revision on offline replay.
    observer_commit = observer_commit or commit
    sources = {}
    for path in SOURCES:
        revision = commit if path == POOL else observer_commit
        sources[path] = subprocess.check_output(
            ['git', 'show', f'{revision}:{path}'], cwd=ROOT)
        digest = record['observer_sources_sha256'][str(path)]
        require(hashlib.sha256(sources[path]).hexdigest() == digest,
                f'stale-referral committed observer source changed: {path}')
    if require_current:
        require((ROOT / PROBE).read_bytes() == sources[PROBE],
                'stale-referral cache probe differs from current source')
    stock_pool, probe = sources[POOL], sources[PROBE]
    overlay = instrumented_source(stock_pool, probe, observe_reads=observe_reads,
                                  archived_hit=not require_current and b'fn hit(&self) -> Hit' in stock_pool)
    require(record['instrumented_pool_sha256'] == hashlib.sha256(overlay).hexdigest(),
        'stale-referral instrumented source overlay differs')

    expected_names = [
        f'resolver-stale-referral-cache-{commit[:7]}-a.json',
        f'resolver-stale-referral-cache-{commit[:7]}-b.json',
        f'resolver-stale-referral-daemon-current-{commit[:7]}-a.json',
        f'resolver-stale-referral-daemon-current-{commit[:7]}-b.json',
    ]
    require([row.get('path') for row in record.get('reports', [])] == expected_names,
            'stale-referral observer report paths differ')
    report_dir = report_dir or ROOT / 'evidence/s05'
    report_paths = [report_dir / name for name in expected_names]
    for metadata, path in zip(record['reports'], report_paths, strict=True):
        require(sha(path) == metadata.get('sha256'),
                f'stale-referral observer report digest differs: {path.name}')
    stock_paths = report_paths[2:]
    compare_independent(*stock_paths, require_current=require_current)
    cache_reports = [json.loads(path.read_bytes()) for path in report_paths[:2]]
    stock = [json.loads(path.read_bytes()) for path in stock_paths]
    for report in cache_reports:
        validate_report(report, require_current=require_current)
    require([report['provenance']['source_commit'] for report in cache_reports]
            == [report['provenance']['source_commit'] for report in stock] == [commit] * 2
            and [report['provenance']['daemon_executable_sha256'] for report in cache_reports]
            == [record['instrumented_daemon_sha256']] * 2,
            'stale-referral instrumented daemon provenance differs')
    require(stock[0]['provenance']['daemon_executable_sha256'] != record['instrumented_daemon_sha256'],
            'stock executable identified as observer')
    runs = record.get('runs', [])
    require(len(runs) == 2 and [row.get('process_id') for row in runs]
            == [report['process_id'] for report in cache_reports]
            and len({row.get('process_id') for row in runs}) == 2
            and len({report['process_id'] for report in stock}) == 2
            and not ({row['process_id'] for row in runs}
                     & {report['process_id'] for report in stock}),
            'stale-referral observer process identity differs')
    snapshots_by_run = [row.get('snapshots') for row in runs]
    verify_rows(snapshots_by_run[0])
    verify_rows(snapshots_by_run[1])
    require(all(all(snapshot['pid'] == row['process_id'] for snapshot in row['snapshots'])
                for row in runs),
            'stale-referral cache snapshot process identity differs')
    projection = lambda rows: [{key: value for key, value in row.items() if key != 'pid'}
                               for row in rows]
    require(projection(snapshots_by_run[0]) == projection(snapshots_by_run[1]),
            'stale-referral cache observations differ across processes')
    require([report['result'] for report in stock]
            == [report['result'] for report in cache_reports],
            'instrumented cache observer changed wire results')
    for row in runs:
        require(re.fullmatch(r'[0-9a-f]{64}', row.get('log_sha256', '')),
                'invalid stale-referral observer log digest')
    if observe_reads:
        for row, report in zip(runs, cache_reports, strict=True):
            verify_reads(row.get('reads'), row['snapshots'], report['result'])
            reject_read_controls(row['reads'], row['snapshots'], report['result'])
    reject_controls(stock[0], stock[1], snapshots_by_run[0], snapshots_by_run[1])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--instrument', metavar='WORKTREE')
    parser.add_argument('--observe-reads', action='store_true',
                        help='also record stale answer selection and the next retry-cache read')
    parser.add_argument('--verify', nargs=7,
                        metavar=('REPORT_A', 'REPORT_B', 'LOG_A', 'LOG_B',
                                 'STOCK_A', 'STOCK_B', 'BINARY_SHA256'))
    args = parser.parse_args()
    if args.instrument:
        require(args.verify is None, 'instrument mode cannot verify a report')
        instrument(args.instrument, observe_reads=args.observe_reads)
        return
    if args.verify:
        first, second, first_rows, second_rows = verify(*args.verify[:6])
        commit = first['provenance']['source_commit']
        binary_sha256 = Path(args.verify[6]).read_text().strip()
        require(len(binary_sha256) == 64 and bytes.fromhex(binary_sha256),
                'instrumented daemon binary digest missing')
        record = {
            'schema': 2 if args.observe_reads else 1,
            'case': 'S05-STALE-002',
            'probe': 'post-publication State cache snapshot in a disposable source overlay',
            'source_commit': commit,
            'runtime_source': capture_runtime_source(ROOT, commit),
            'instrumented_pool_sha256': sha(Path(args.verify[2]).parent / 'instrumented-pool.rs'),
            'instrumented_daemon_sha256': binary_sha256,
            'rustc_version': subprocess.check_output(
                ['rustc', '+1.99.1', '--version'], text=True).strip(),
            'observer_sources_sha256': {str(path): sha(ROOT / path) for path in SOURCES},
            'reports': [
                {'path': str(Path(path).name), 'sha256': sha(Path(path))}
                for path in (*args.verify[:2], *args.verify[4:6])
            ],
            'runs': [
                {'process_id': report['process_id'], 'snapshots': rows,
                 'log_sha256': sha(Path(log))}
                for report, rows, log in zip((first, second), (first_rows, second_rows),
                                             args.verify[2:4], strict=True)
            ],
            'controls_rejected': list(CONTROLS),
        }
        if args.observe_reads:
            record['probe'] = 'publication and cached stale reads in a disposable source overlay'
            record['controls_rejected'].extend(READ_CONTROLS)
            for row, log in zip(record['runs'], args.verify[2:4], strict=True):
                row['reads'] = snapshots(log, marker=READ_MARKER)
        verify_record(record, report_dir=Path(args.verify[0]).parent)
        print(json.dumps(record, indent=2, sort_keys=True))
        return
    parser.error('select --instrument or --verify')


if __name__ == '__main__':
    main()
