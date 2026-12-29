"""Refresh native positive/negative admission on source-bound stock and observer builds."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from capture_process import run_trial
from committed_sources import source_digests
from compare_policy_lists import require
import observe_admission_cache as admission
import native_stock_build as stock
from runtime_source import capture_runtime_source, same_runtime_source, validate_runtime_source

ROOT = admission.ROOT
SELF = 'tools/reference/admission_cache_refresh.py'
BATCH_READER = 'tools/reference/committed_sources.py'
SOURCES = tuple(dict.fromkeys((SELF, BATCH_READER, 'tools/reference/observe_admission_cache.py',
    str(admission.PROBE), 'tools/reference/native_stock_build.py',
    'tools/reference/runtime_source.py', 'tools/reference/capture_process.py',
    'tools/reference/compare_resolver_stale.py',
    *(p for replay in admission.SUITES.values() for p in replay.SOURCES))))
PROFILES = [(role, repeat, suite) for role in ('stock', 'observer') for repeat in ('a', 'b')
            for suite in admission.SUITES]
SCOPE = dict(transport='Udp', validation=False, physical_ingress=True,
             representative_load=False, performance_credit=False, accepted_mcdc_pairs=0,
             independent_review='pending', integrated_acceptance=False)


def same(a, b):
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def committed(commit, path):
    return subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT)


def sources(commit, *, current=False, schema=2):
    # Only archived v1 builds predate the batch reader in the capture recipe.
    require(type(schema) is int and (schema == 2 or (schema == 1 and not current)),
            'native cache refresh build schema differs')
    paths = SOURCES if schema == 2 else tuple(p for p in SOURCES if p != BATCH_READER)
    result = source_digests(ROOT, commit, paths)
    if current:
        require(all(admission.sha(ROOT / path) == digest for path, digest in result.items()),
                'admission refresh producer source changed or is uncommitted')
    return result


def checked_build(work):
    record = json.loads((work / 'build-record.json').read_bytes())
    require(record['source_sha256'] == sources(record['producer_commit'], current=True, schema=record['schema']),
            'admission refresh build source differs')
    validate_runtime_source(record['runtime_source'], ROOT, record['producer_commit'])
    require(stock.audit(work / 'stock') == record['stock'], 'admission refresh stock build differs')
    require(record['stock']['binary_sha256'] != record['observer']['binary_sha256'],
            'admission refresh observer substituted for stock')
    return record


def prepare(work):
    require(not (work / 'build-record.json').exists(), 'do not overwrite an admission refresh build')
    ordinary = stock.audit(work / 'stock')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    manifest = sources(commit, current=True)
    runtime = capture_runtime_source(ROOT, commit)
    require(same_runtime_source(ROOT, ordinary['source_commit'], commit),
            'admission refresh stock runtime differs')
    folder = work / 'observer'; folder.mkdir()
    checkout = folder / 'checkout'
    stock.build_checkout(ROOT, checkout, ordinary['source_commit'])
    base = committed(ordinary['source_commit'], admission.POOL).decode()
    probe = committed(ordinary['source_commit'], admission.PROBE).decode()
    expected = admission.overlay(base, probe).encode()
    (checkout / admission.POOL).write_bytes(expected)
    env = os.environ | stock.BUILD_ENV | dict(CARGO_TARGET_DIR=str(work / 'target'))
    with (folder / 'clean.log').open('w') as log:
        subprocess.run(['cargo', '+1.99.1', 'clean', *[a for p in ordinary['cleaned_packages'] for a in ('-p', p)]],
                       cwd=checkout, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
    with (folder / 'build.log').open('w') as log, (folder / 'artifacts.jsonl').open('w') as stream:
        subprocess.run(['cargo', '+1.99.1', *stock.CARGO_ARGS], cwd=checkout, env=env,
                       stdout=stream, stderr=log, check=True)
    messages = [json.loads(line) for line in (folder / 'artifacts.jsonl').read_text().splitlines()]
    artifacts = stock.project_artifacts(messages, checkout)
    require(messages[-1] == dict(reason='build-finished', success=True), 'admission refresh observer build failed')
    shutil.copy2(work / 'target/debug/tdnsd', folder / 'tdnsd')
    observer = dict(source_commit=ordinary['source_commit'], overlay_sha256=hashlib.sha256(expected).hexdigest(),
                    binary_sha256=admission.sha(folder / 'tdnsd'), project_artifacts=artifacts,
                    cargo_args=stock.CARGO_ARGS, environment=stock.BUILD_ENV, rustc=ordinary['rustc'],
                    build_log_sha256=admission.sha(folder / 'build.log'),
                    artifact_sha256=admission.sha(folder / 'artifacts.jsonl'), clean_log_sha256=admission.sha(folder / 'clean.log'))
    record = dict(schema=2, producer_commit=commit, source_sha256=manifest, runtime_source=runtime,
                  stock=ordinary, observer=observer)
    require(observer['binary_sha256'] != ordinary['binary_sha256'], 'admission refresh variants are identical')
    (work / 'build-record.json').write_text(json.dumps(record, indent=2) + '\n')
    checked_build(work)


def worker(work, role, repeat, suite):
    outer = os.environ['TDNS_ADMISSION_REFRESH_PARENT_NETNS']
    namespace = os.readlink('/proc/self/ns/net')
    require(namespace != outer and [r['ifname'] for r in json.loads(subprocess.check_output(['ip', '-j', 'link']))] == ['lo'] and
            all(json.loads(subprocess.check_output(['ip', '-j', family, 'route'])) == [] for family in ('-4', '-6')),
            'admission refresh worker is not loopback isolated')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    record = checked_build(work)
    binary = work / role / 'tdnsd'
    require(admission.sha(binary) == record[role]['binary_sha256'], 'admission refresh executable changed')
    actor = dict(pid=os.getpid(), netns=namespace, parent_netns=outer)
    print(json.dumps(dict(execution=actor)), flush=True)
    env = os.environ | dict(TDNS_NATIVE_NEG_PARENT_NETNS=outer, TDNS_POS_EDE_PARENT_NETNS=outer,
        TDNS_NATIVE_NEG_SOURCE_COMMIT=record['producer_commit'], TDNS_POS_EDE_SOURCE_COMMIT=record['producer_commit'])
    os.execve(sys.executable, [sys.executable, '-B', admission.SUITES[suite].__file__, str(binary)], env)


def collect(work):
    record = checked_build(work)
    require(not (work / 'collection.json').exists(), 'do not overwrite admission refresh observations')
    receipts = []
    for role, repeat, suite in PROFILES:
        name = f'{role}-{repeat}-{suite}.log'; log = work / name
        require(not log.exists(), 'do not overwrite an admission refresh trial')
        command = ['env', 'TDNS_ADMISSION_REFRESH_PARENT_NETNS=' + os.readlink('/proc/self/ns/net'),
                   'unshare', '-Urn', sys.executable, '-B', str(ROOT / SELF), '--worker', str(work), role, repeat, suite]
        pid = run_trial(command, cwd=ROOT, log=log, timeout=60)
        lines = log.read_text().splitlines()
        require(len(lines) == 2, 'admission refresh worker emitted unexpected output')
        actor = json.loads(lines[0])['execution']
        require(actor['pid'] == pid and actor['netns'] != actor['parent_netns'], 'admission refresh worker witness differs')
        path = Path(lines[1]).resolve(); require(path.is_file(), 'admission refresh raw report missing')
        typed = json.loads(path.read_bytes()); admission.SUITES[suite].validate_report(typed)
        stderr = path.parent / 'daemon.stderr'
        snapshots = [json.loads(line[len(admission.MARKER):]) for line in stderr.read_text().splitlines()
                     if line.startswith(admission.MARKER)]
        if role == 'stock': require(not snapshots, 'stock daemon emitted observer snapshots')
        else: admission.verify_snapshots(suite, snapshots, typed['process_id'])
        receipts.append(dict(role=role, repeat=repeat, suite=suite, execution=actor, exit_code=0,
            worker_log_sha256=admission.sha(log), report_path=str(path), report_sha256=admission.sha(path),
            stderr_sha256=admission.sha(stderr), snapshots=snapshots, report=typed))
        print('Captured', role, repeat, suite, flush=True)
    (work / 'collection.json').write_text(json.dumps(dict(producer_commit=record['producer_commit'], runs=receipts), indent=2) + '\n')


def observations(record, receipts):
    runs = []
    for role in ('stock', 'observer'):
        for repeat in ('a', 'b'):
            suites = {}
            for suite in admission.SUITES:
                row, = [r for r in receipts if (r['role'], r['repeat'], r['suite']) == (role, repeat, suite)]
                suites[suite] = dict(report=row['report'], snapshots=row['snapshots'], log_sha256=row['stderr_sha256'])
            runs.append(dict(variant=role, suites=suites))
    commit = record['producer_commit']
    return dict(schema=1, cases=['S05-STALE-001', 'S05-POS-EDE-ADMISSION'], source_commit=commit,
        tools_tree=subprocess.check_output(['git', 'rev-parse', commit + ':tools/reference'], cwd=ROOT, text=True).strip(),
        runtime_source=record['runtime_source'], overlay_sha256=record['observer']['overlay_sha256'],
        runs=runs, controls_rejected=list(admission.CONTROLS))


def validate(report, *, current=True):
    require(type(current) is bool, 'admission refresh qualification mode must be boolean')
    require(type(report) is dict and type(report.get('schema')) is int and report['schema'] == 1 and
            same(report['scope'], SCOPE), 'admission refresh schema or scope differs')
    build = report['build']; commit = build['producer_commit']
    require(build['source_sha256'] == sources(commit, current=current, schema=build['schema']),
            'admission refresh source manifest differs')
    validate_runtime_source(build['runtime_source'], ROOT, commit, require_current=current)
    stock.validate(build['stock'], require_current=current)
    validate_runtime_source(build['runtime_source'], ROOT, build['observer']['source_commit'], require_current=current)
    require(same_runtime_source(ROOT, build['stock']['source_commit'], commit) and
            build['stock']['binary_sha256'] != build['observer']['binary_sha256'], 'admission refresh build variants differ')
    original = committed(build['observer']['source_commit'], admission.POOL).decode()
    probe = committed(build['observer']['source_commit'], admission.PROBE).decode()
    require(hashlib.sha256(admission.overlay(original, probe).encode()).hexdigest() == build['observer']['overlay_sha256'] and
            same(build['observer']['cargo_args'], stock.CARGO_ARGS) and
            same(build['observer']['environment'], stock.BUILD_ENV) and build['observer']['rustc'] == build['stock']['rustc'],
            'admission refresh observer overlay differs')
    receipts = report['executions']
    require([(r['role'], r['repeat'], r['suite']) for r in receipts] == PROFILES, 'admission refresh trial schedule differs')
    pids = []
    for row in receipts:
        actor = row['execution']
        require(type(actor['pid']) is int and actor['pid'] > 0 and actor['netns'] != actor['parent_netns'] and
                all(type(actor[k]) is str and re.fullmatch(r'net:\[\d+\]', actor[k]) for k in ('netns', 'parent_netns')) and
                type(row['exit_code']) is int and row['exit_code'] == 0, 'admission refresh process or namespace witness differs')
        pids.extend((actor['pid'], row['daemon_pid']))
        require(type(row['daemon_pid']) is int and row['daemon_pid'] > 0, 'admission refresh daemon identity missing')
    require(len(pids) == len(set(pids)) == 16, 'admission refresh process identity reused')
    admission.verify(report['admission'], require_current=current)
    require(report['admission']['source_commit'] == commit and
            same(report['admission']['runtime_source'], build['runtime_source']) and
            report['admission']['overlay_sha256'] == build['observer']['overlay_sha256'],
            'admission refresh observation binding differs')
    for index, row in enumerate(receipts):
        measured = report['admission']['runs'][index // 2]['suites'][row['suite']]
        require(measured['report']['process_id'] == row['daemon_pid'] and
                measured['report']['provenance']['daemon_executable_sha256'] == build[row['role']]['binary_sha256'] and
                measured['log_sha256'] == row['stderr_sha256'] and
                hashlib.sha256((json.dumps(measured['report'], indent=2) + '\n').encode()).hexdigest() == row['report_sha256'],
                'admission refresh executable or report binding differs')
    text = json.dumps(report)
    require(all(word not in text for word in ('query_hex', 'response_hex', '/home/', '/mnt/')),
            'admission refresh public report contains raw packets or private paths')
    return len(receipts)


def audit_build(work, record):
    require(same(checked_build(work), record), 'admission refresh retained build record differs')
    observer = record['observer']; folder = work / 'observer'; checkout = folder / 'checkout'
    require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=checkout, text=True).strip() == observer['source_commit'] and
            subprocess.check_output(['git', 'diff', 'HEAD', '--name-only'], cwd=checkout, text=True).splitlines() == [str(admission.POOL)] and
            not subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard'], cwd=checkout, text=True).strip() and
            not subprocess.check_output(['git', 'ls-files', '--others', '--ignored', '--exclude-standard', '--', '.cargo'], cwd=checkout, text=True).strip(),
            'admission refresh private observer source has unrecorded changes')
    require(admission.sha(checkout / admission.POOL) == observer['overlay_sha256'], 'admission refresh retained overlay changed')
    for name, field in (('tdnsd', 'binary_sha256'), ('build.log', 'build_log_sha256'),
                        ('clean.log', 'clean_log_sha256'), ('artifacts.jsonl', 'artifact_sha256')):
        require(admission.sha(folder / name) == observer[field], 'admission refresh retained build artifact changed')
    stream = [json.loads(line) for line in (folder / 'artifacts.jsonl').read_text().splitlines()]
    require(stock.project_artifacts(stream, checkout) == observer['project_artifacts'] and
            stream[-1] == dict(reason='build-finished', success=True), 'admission refresh compiler stream differs')


def build_report(work):
    record = checked_build(work); audit_build(work, record)
    collection = json.loads((work / 'collection.json').read_bytes())
    require(collection['producer_commit'] == record['producer_commit'], 'admission refresh collection source differs')
    receipts = collection['runs']; normalized = []
    for row in receipts:
        path = Path(row['report_path'])
        require(admission.sha(path) == row['report_sha256'] and json.loads(path.read_bytes()) == row['report'] and
                admission.sha(path.parent / 'daemon.stderr') == row['stderr_sha256'], 'admission refresh retained report or diagnostics changed')
        snapshots = [json.loads(line[len(admission.MARKER):])
                     for line in (path.parent / 'daemon.stderr').read_text().splitlines() if line.startswith(admission.MARKER)]
        require(same(snapshots, row['snapshots']), 'admission refresh retained snapshots differ')
        log = work / f'{row["role"]}-{row["repeat"]}-{row["suite"]}.log'
        lines = log.read_text().splitlines()
        require(admission.sha(log) == row['worker_log_sha256'] and len(lines) == 2 and
                json.loads(lines[0]) == dict(execution=row['execution']) and Path(lines[1]).resolve() == path,
                'admission refresh retained execution witness differs')
        normalized.append({**{k: v for k, v in row.items() if k not in ('report_path', 'report', 'snapshots')},
                           'daemon_pid': row['report']['process_id']})
    result = observations(record, receipts); admission.verify(result); admission.controls(result)
    report = dict(schema=1, scope=SCOPE, build=record, admission=result, executions=normalized)
    validate(report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--prepare', type=Path); mode.add_argument('--collect', type=Path)
    mode.add_argument('--worker', nargs=4); mode.add_argument('--build-report', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.worker: worker(Path(args.worker[0]), *args.worker[1:])
    elif args.prepare: prepare(args.prepare.resolve())
    elif args.collect: collect(args.collect.resolve())
    else:
        require(args.output is not None and not args.output.exists(), 'supply a new admission refresh output')
        report = build_report(args.build_report.resolve())
        args.output.write_text(json.dumps(report, indent=2) + '\n')
        print(validate(report), 'admission refresh runs verified; independent review pending.')
