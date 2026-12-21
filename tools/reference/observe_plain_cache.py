#!/usr/bin/env python3
"""Inspect the late plain retry in a disposable Rust source worktree."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess

from compare_policy_lists import require
from runtime_source import capture_runtime_source, validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
POOL = 'crates/tdns-resolver/src/pool.rs'
PROBE = 'tools/reference/plain_cache_observer.rs'
SOURCES = (
    'tools/reference/observe_plain_cache.py',
    'tools/reference/capture_plain_cache_observer.sh',
    PROBE,
    'crates/tdnsd/tests/resolver_failure.rs',
    POOL,
    'Cargo.toml',
    'Cargo.lock',
    'rust-toolchain.toml',
)
MARKER = 'synthetic-plain-cache '
TEST = 's05_failure_001_late_plain_reply_keeps_complete_cache_entry'
ANCHOR = '            state.flights.remove(&self.key);\n            sender.send_replace(Some(result));'
CONTROLS = (
    'publisher order changed',
    'complete entry removed',
    'plain entry admitted',
    'byte accounting changed',
    'flight accounting changed',
    'daemon process reused',
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def at_commit(commit, path):
    blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                          capture_output=True, check=False)
    require(blob.returncode == 0, f'plain observer source missing: {path}')
    return blob.stdout


def instrumented_source(stock, probe):
    text = stock.decode()
    require(text.count(ANCHOR) == 1, 'plain observer publication point changed')
    replacement = '''            state.flights.remove(&self.key);
            let snapshot = observe_plain_cache(&state, &self.key, self.limits);
            sender.send_replace(Some(result));
            drop(state);
            if let Some(snapshot) = snapshot {
                eprintln!("synthetic-plain-cache {snapshot}");
            }'''
    return (text.replace(ANCHOR, replacement) + '\n' + probe.decode()).encode()


def instrument():
    require((Path('.git').is_file() and not subprocess.check_output(
        ['git', 'status', '--porcelain', '--untracked-files=all', '--', 'crates'],
        text=True).strip()), 'plain observer needs a clean disposable worktree')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    capture_runtime_source(Path.cwd(), commit)
    pool = Path(POOL)
    pool.write_bytes(instrumented_source(pool.read_bytes(), Path(PROBE).read_bytes()))


def snapshots(log):
    rows = []
    data = log.read_text()
    require(f'test {TEST} ... ok' in data and
            'test result: ok. 1 passed; 0 failed' in data,
            'plain observer daemon test did not pass')
    for line in data.splitlines():
        offset = line.find(MARKER)
        if offset >= 0:
            rows.append(json.loads(line[offset + len(MARKER):]))
    return rows


def verify_rows(rows):
    require(len(rows) == 2, 'plain observer publication count changed')
    require([row['publisher_need_signatures'] for row in rows] == [True, False],
            'plain observer publisher order changed')
    for index, row in enumerate(rows):
        complete = row['complete']
        require(type(row['pid']) is int and row['pid'] > 0
                and row['entries'] == row['order'] == 1
                and row['failures'] == 0 and row['flights'] == 1 - index,
                'plain observer flight or entry accounting changed')
        require(row['plain'] is None, 'plain observer admitted weak entry')
        require(complete is not None and complete['ttl'] == 60
                and complete['requested_signatures'] is True
                and complete['fresh'] is True and complete['eligible'] is True,
                'plain observer lost complete entry')
        require(type(complete['charge']) is int and complete['charge'] > 0
                and row['bytes'] == complete['charge'],
                'plain observer byte accounting changed')
    require(rows[0]['pid'] == rows[1]['pid']
            and rows[0]['complete'] == rows[1]['complete']
            and rows[0]['bytes'] == rows[1]['bytes'],
            'plain observer complete entry changed between publications')


def verify_record(record, *, require_current=True):
    commit = record['source_commit']
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=ROOT, check=False, capture_output=True).returncode == 0
            and set(record['source_sha256']) == set(SOURCES)
            and record['case'] == 'S05-FAILURE-001'
            and record['test'] == TEST
            and record['rustc_version'].startswith('rustc 1.99.1 ')
            and record['controls_rejected'] == list(CONTROLS),
            'plain observer source or case identity differs')
    crates_tree = subprocess.check_output(['git', 'rev-parse', f'{commit}:crates'],
                                          cwd=ROOT, text=True).strip()
    require(record['crates_tree'] == crates_tree,
            'plain observer crates tree differs')
    if require_current:
        require(crates_tree == subprocess.check_output(
            ['git', 'rev-parse', 'HEAD:crates'], cwd=ROOT, text=True).strip()
            and not subprocess.check_output(
                ['git', 'status', '--porcelain', '--untracked-files=all', '--', 'crates'],
                cwd=ROOT, text=True).strip(),
                'plain observer current crates tree differs')
    for path, digest in record['source_sha256'].items():
        require(sha(at_commit(commit, path)) == digest
                and (not require_current or sha((ROOT / path).read_bytes()) == digest),
                f'plain observer source digest differs: {path}')
    validate_runtime_source(record.get('runtime_source'), ROOT, commit,
                            require_current=require_current)
    stock = at_commit(commit, POOL)
    probe = at_commit(commit, PROBE)
    require(record['instrumented_pool_sha256'] == sha(instrumented_source(stock, probe))
            and record['stock_pool_sha256'] == sha(stock),
            'plain observer overlay digest differs')
    require(set(record['log_sha256']) == {'first', 'second'}
            and all(len(value) == 64 for value in record['log_sha256'].values())
            and len(record['test_binary_sha256']) == 64
            and len(record['daemon_binary_sha256']) == 64,
            'plain observer run digest differs')
    first, second = record['runs']
    verify_rows(first)
    verify_rows(second)
    require(first[0]['pid'] != second[0]['pid'], 'plain observer daemon process reused')
    require([{k: v for k, v in row.items() if k != 'pid'} for row in first]
            == [{k: v for k, v in row.items() if k != 'pid'} for row in second],
            'plain observer independent cache observations differ')


def report(folder):
    source = folder / 'source'
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source,
                                     text=True).strip()
    first = snapshots(folder / 'first.log')
    second = snapshots(folder / 'second.log')
    source_sha256 = {path: sha(at_commit(commit, path)) for path in SOURCES}
    test_binary = Path((folder / 'test-binary.path').read_text().strip())
    record = {
        'case': 'S05-FAILURE-001', 'test': TEST, 'source_commit': commit,
        'source_sha256': source_sha256,
        'runtime_source': capture_runtime_source(ROOT, commit),
        'crates_tree': subprocess.check_output(
            ['git', 'rev-parse', f'{commit}:crates'], cwd=ROOT, text=True).strip(),
        'stock_pool_sha256': sha(at_commit(commit, POOL)),
        'instrumented_pool_sha256': sha((source / POOL).read_bytes()),
        'test_binary_sha256': sha(test_binary.read_bytes()),
        'daemon_binary_sha256': sha((folder / 'target/debug/tdnsd').read_bytes()),
        'rustc_version': subprocess.check_output(
            ['rustc', '+1.99.1', '--version'], text=True).strip(),
        'log_sha256': {name: sha((folder / f'{name}.log').read_bytes())
                       for name in ('first', 'second')},
        'runs': [first, second], 'controls_rejected': list(CONTROLS),
    }
    verify_record(record)
    mutations = []
    for key, value in (
            ('publisher_need_signatures', True), ('complete', None),
            ('plain', {'ttl': 60}), ('bytes', 0), ('flights', 9)):
        changed = copy.deepcopy(record)
        changed['runs'][1][1][key] = value
        mutations.append(changed)
    reused = copy.deepcopy(record)
    for row in reused['runs'][1]:
        row['pid'] = reused['runs'][0][0]['pid']
    mutations.append(reused)
    for label, changed in zip(CONTROLS, mutations, strict=True):
        try:
            verify_record(changed)
        except ValueError:
            continue
        raise ValueError(f'plain observer control accepted: {label}')
    (folder / 'report.json').write_text(json.dumps(record, indent=2) + '\n')
    print(folder / 'report.json')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--instrument', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--verify', type=Path)
    args = parser.parse_args()
    if args.instrument:
        instrument()
    elif args.report:
        report(args.report)
    elif args.verify:
        verify_record(json.loads(args.verify.read_bytes()))
        print('Plain cache observer report verified offline.')
    else:
        parser.error('select --instrument, --report or --verify')


if __name__ == '__main__':
    main()
