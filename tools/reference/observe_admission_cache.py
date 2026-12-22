#!/usr/bin/env python3
"""Observe Q027 positive/negative admission through frozen daemon replays."""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

from compare_policy_lists import require
from compare_resolver_stale import check_record
from policy_report_wire import record_sections
import replay_native_negative_malformed as negative
import replay_native_positive_ede as positive
from runtime_source import capture_runtime_source, validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
POOL = Path('crates/tdns-resolver/src/pool.rs')
PROBE = Path('tools/reference/admission_cache_observer.rs')
TOOLS = Path('tools/reference')
MARKER = 'synthetic-admission-cache '
VARIANTS = ('stock', 'stock', 'observer', 'observer')
SUITES = {'negative': negative, 'positive': positive}
ANCHORS = {
    'publication': '            state.flights.remove(&self.key);\n            sender.send_replace(Some(result));',
    'warm': '                return Ok(hit);',
    'failure-hit': '            if let Some(reason) = failure {\n                return Err(reason);\n            }',
}
CONTROLS = (
    'snapshot missing', 'malformed diagnostic retained', 'negative lifetime changed',
    'unrelated SOA admitted', 'failure backoff missing', 'wrong selected answer',
    'cache accounting changed', 'extra flight', 'process reused', 'stock substituted',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def overlay(stock, probe):
    for label, anchor in ANCHORS.items():
        require(stock.count(anchor) == 1, f'admission observer {label} anchor changed')
    stock = stock.replace(ANCHORS['publication'], '''            state.flights.remove(&self.key);
            let snapshot = observe_admission_cache(&state, &self.key, self.limits, "publish", None);
            sender.send_replace(Some(result));
            drop(state);
            if let Some(snapshot) = snapshot {
                eprintln!("synthetic-admission-cache {snapshot}");
            }''')
    stock = stock.replace(ANCHORS['warm'], '''                let snapshot = observe_admission_cache(&state, &key, limits, "warm", Some(&hit));
                drop(state);
                if let Some(snapshot) = snapshot {
                    eprintln!("synthetic-admission-cache {snapshot}");
                }
                return Ok(hit);''')
    stock = stock.replace(ANCHORS['failure-hit'], '''            if let Some(reason) = failure {
                let snapshot = observe_admission_cache(&state, &key, limits, "failure-hit", None);
                drop(state);
                if let Some(snapshot) = snapshot {
                    eprintln!("synthetic-admission-cache {snapshot}");
                }
                return Err(reason);
            }''')
    return stock + '\n' + probe


def expected_diagnostics(spec, packets, index):
    """Read exact EDE payloads from the independent pinned peer packet."""
    wire = positive.peer_reply(spec, packets, index, 1)
    _, _, additional = record_sections(wire)
    errors = []
    for record in additional:
        if record.kind != 41:
            continue
        data = record.data
        while data:
            require(len(data) >= 4, 'pinned admission peer option truncated')
            code, length = struct.unpack_from('!HH', data)
            require(len(data) >= 4 + length, 'pinned admission peer option length changed')
            if code == 15 and length >= 2:
                errors.append(data[4:4 + length].hex())
            data = data[4 + length:]
    return errors


def verify_snapshots(suite, rows, pid):
    fixture = SUITES[suite].fixture()
    spec = fixture[0]
    require(len(rows) == 2 * len(spec['scenarios']), 'admission snapshot count changed')
    charges = {}
    for index, scenario in enumerate(spec['scenarios']):
        rejected = suite == 'negative' and scenario['id'] == 'S05-NEG-UNRELATED-SOA'
        global_entries = (1 if index < 2 else 2) if suite == 'negative' else index + 1
        global_failures = int(suite == 'negative' and index > 0)
        for offset, event in enumerate(('publish', 'failure-hit' if rejected else 'warm')):
            row = rows[2 * index + offset]
            expected = dict(pid=pid, event=event, name=scenario['name'] + '.', route=0,
                            generation=0, unchecked=False, entries=row.get('entries'),
                            failure=row.get('failure'), flights=0, scopes=0,
                            global_entries=global_entries, global_failures=global_failures,
                            global_flights=0, order=global_entries, bytes=row.get('bytes'),
                            cached=True if event == 'warm' else None)
            check_record(row, expected, 'admission cache identity or counters')
            if rejected:
                require(row['entries'] == [] and type(row['failure']) is dict,
                        'unrelated SOA was admitted or failure backoff missing')
                failure = row['failure']
                require(failure == dict(reason='Upstream', remaining_secs=failure.get('remaining_secs'))
                        and type(failure['remaining_secs']) is int
                        and 9 <= failure['remaining_secs'] <= 10,
                        'admission failure backoff differs')
            else:
                require(row['failure'] is None and len(row['entries']) == 1,
                        'admission answer or failure cache differs')
                entry = row['entries'][0]
                charge = entry.get('charge')
                require(type(charge) is int and charge > 0, 'admission entry charge differs')
                charges.setdefault(scenario['name'], charge)
                diagnostics = expected_diagnostics(spec, fixture[1], index) if suite == 'positive' else []
                expected_entry = dict(
                    ttl=spec['answer_ttl'] if suite == 'positive' else min(spec['soa_ttl'], spec['soa_minimum']),
                    positive=suite == 'positive', negative_with_soa=suite == 'negative',
                    fresh=True, eligible=True, stale_allowed=True, validating=False,
                    need_signatures=True, signatures_requested=True, ecs=None, client_source=None,
                    retry_set=False, charge=charges[scenario['name']], diagnostics_hex=diagnostics,
                    selected_entry_matches=True if event == 'warm' else None)
                check_record(entry, expected_entry, 'admission retained entry')
            require(type(row['bytes']) is int and row['bytes'] == sum(charges.values()),
                    'admission cache byte accounting differs')


def verify(record, *, require_current=True):
    commit = record.get('source_commit', '')
    require(record.get('schema') == 1 and record.get('cases') == ['S05-STALE-001', 'S05-POS-EDE-ADMISSION']
            and re.fullmatch('[a-f0-9]{40}', commit)
            and record.get('tools_tree') == git('rev-parse', f'{commit}:{TOOLS}')
            and record.get('controls_rejected') == list(CONTROLS), 'admission observer provenance differs')
    validate_runtime_source(record.get('runtime_source'), ROOT, commit, require_current=require_current)
    stock, probe = [subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT, text=True)
                    for path in (POOL, PROBE)]
    require(record['overlay_sha256'] == hashlib.sha256(overlay(stock, probe).encode()).hexdigest(),
            'admission observer overlay differs')
    require(len(record['runs']) == len(VARIANTS), 'admission run count differs')
    pids, binaries, baseline = set(), {}, {}
    for variant, run in zip(VARIANTS, record['runs'], strict=True):
        require(run['variant'] == variant and set(run['suites']) == set(SUITES),
                'admission run variants differ')
        for suite, replay in SUITES.items():
            measured = run['suites'][suite]
            report = measured['report']
            replay.validate_report(report, require_current=require_current)
            require(report['provenance']['source_commit'] == commit, 'admission daemon source differs')
            pid = report['process_id']
            require(pid not in pids, 'admission process reused')
            pids.add(pid)
            digest = report['provenance']['daemon_executable_sha256']
            require(binaries.setdefault(variant, digest) == digest, 'admission executable changed')
            normalized = {key: value for key, value in report.items()
                          if key not in ('process_id', 'provenance')}
            check_record(normalized, baseline.setdefault(suite, normalized), 'admission stock/observer wire results')
            require(re.fullmatch('[a-f0-9]{64}', measured['log_sha256']), 'admission log digest invalid')
            if variant == 'stock':
                require(measured['snapshots'] == [], 'stock emitted admission observations')
            else:
                verify_snapshots(suite, measured['snapshots'], pid)
    require(binaries['stock'] != binaries['observer'], 'stock substituted for admission observer')


def controls(record):
    samples = record['runs'][2]['suites']
    def reject(suite, change):
        rows = copy.deepcopy(samples[suite]['snapshots'])
        change(rows)
        try:
            verify_snapshots(suite, rows, samples[suite]['report']['process_id'])
        except ValueError:
            return
        raise ValueError('admission cache control accepted')
    reject('positive', lambda rows: rows.pop())
    reject('positive', lambda rows: rows[4]['entries'][0].update(diagnostics_hex=['ff']))
    reject('negative', lambda rows: rows[4]['entries'][0].update(ttl=30))
    reject('negative', lambda rows: rows[2].update(entries=[copy.deepcopy(rows[0]['entries'][0])]))
    reject('negative', lambda rows: rows[3].update(failure=None))
    reject('positive', lambda rows: rows[5]['entries'][0].update(selected_entry_matches=False))
    reject('positive', lambda rows: rows[5].update(bytes=rows[5]['bytes'] + 1))
    reject('positive', lambda rows: rows[5].update(global_flights=1))
    # Process and executable substitutions exercise the full provenance check.
    for mutate in (
        lambda broken: broken['runs'][3]['suites']['positive']['report'].update(
            process_id=broken['runs'][2]['suites']['positive']['report']['process_id']),
        lambda broken: [measured['report']['provenance'].update(daemon_executable_sha256=
            broken['runs'][0]['suites']['positive']['report']['provenance']['daemon_executable_sha256'])
            for run in broken['runs'][2:] for measured in run['suites'].values()],
    ):
        broken = copy.deepcopy(record)
        mutate(broken)
        try:
            verify(broken, require_current=False)
        except ValueError:
            continue
        raise ValueError('admission provenance control accepted')


def capture():
    git('fetch', 'origin', 'dev', '--quiet')
    git('merge-base', '--is-ancestor', 'origin/dev', 'HEAD')
    require(not git('status', '--porcelain', '--untracked-files=all', '--', 'crates', 'vendor',
                    'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', str(TOOLS)),
            'commit admission observer sources before measuring')
    commit = git('rev-parse', 'HEAD')
    runtime = capture_runtime_source(ROOT, commit)
    folder = ROOT / '.reference/admission-cache'
    folder.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='capture.', dir=folder))
    print(f'Build and capture logs in {work}', file=sys.stderr, flush=True)
    src, scratch = work / 'source', work / 'tmp'
    scratch.mkdir()
    git('worktree', 'add', '--quiet', '--detach', str(src), commit)
    parent_netns = os.readlink('/proc/self/ns/net')
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / 'target'), CARGO_INCREMENTAL='0',
               CARGO_PROFILE_DEV_DEBUG='0', TMPDIR=str(scratch),
               TDNS_NATIVE_NEG_PARENT_NETNS=parent_netns, TDNS_POS_EDE_PARENT_NETNS=parent_netns,
               TDNS_NATIVE_NEG_SOURCE_COMMIT=commit, TDNS_POS_EDE_SOURCE_COMMIT=commit)
    runs = []
    try:
        for variant in ('stock', 'observer'):
            if variant == 'observer':
                pool = src / POOL
                pool.write_text(overlay(pool.read_text(), (src / PROBE).read_text()))
            with (work / f'{variant}-build.log').open('w') as log:
                subprocess.run(['cargo', '+1.99.1', 'build', '--locked', '--offline', '-p', 'tdnsd'],
                               cwd=src, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
            binary = work / 'target/debug/tdnsd'
            digest = sha(binary)
            shutil.copy2(binary, work / f'{variant}-tdnsd')
            for repeat in ('a', 'b'):
                measured = {}
                for suite, replay in SUITES.items():
                    with (work / f'{variant}-{repeat}-{suite}.log').open('w') as log:
                        path = subprocess.check_output(
                            ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                             '-B', replay.__file__, str(binary)], cwd=ROOT, env=env,
                            stderr=log, timeout=60, text=True).strip()
                    report_path = Path(path)
                    report = json.loads(report_path.read_bytes())
                    require(report['provenance']['daemon_executable_sha256'] == digest == sha(binary),
                            'admission binary changed during replay')
                    log = report_path.parent / 'daemon.stderr'
                    rows = [json.loads(line[len(MARKER):]) for line in log.read_text().splitlines()
                            if line.startswith(MARKER)]
                    measured[suite] = dict(report=report, snapshots=rows, log_sha256=sha(log))
                runs.append(dict(variant=variant, suites=measured))
        record = dict(schema=1, cases=['S05-STALE-001', 'S05-POS-EDE-ADMISSION'],
                      source_commit=commit, tools_tree=git('rev-parse', f'{commit}:{TOOLS}'),
                      runtime_source=runtime, overlay_sha256=sha(src / POOL), runs=runs,
                      controls_rejected=list(CONTROLS))
        verify(record)
        controls(record)
        output = work / f'resolver-admission-cache-{commit[:7]}.json'
        output.write_text(json.dumps(record, indent=2) + '\n')
        # Preserve the measured executables and raw observations while
        # reclaiming only this capture's disposable compilation products.
        subprocess.run(['cargo', '+1.99.1', 'clean', '--target-dir', env['CARGO_TARGET_DIR']],
                       cwd=ROOT, check=True, stdout=sys.stderr, stderr=sys.stderr)
        print(output)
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
        verify(record)
        controls(record)
        print('Admission cache publications and reads verified.')
