"""Capture and audit current native cache behavior against frozen original inputs."""

import argparse
import copy
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from capture_process import collect_profiles, run_trial
import capture_s05_cache_evidence as previous
import cache_state_wire as packet
from committed_sources import source_digests
from compare_policy_lists import require
import native_observer_build as observer_build
import native_stock_build as stock
import observe_s05_cache as observer
from runtime_source import capture_runtime_source, validate_runtime_source

ROOT = previous.ROOT
SELF = 'tools/reference/cache_state_refresh.py'
MODULES = {suite: importlib.import_module('replay_native_' + suite) for suite in previous.SUITES}
BATCH_READER = 'tools/reference/committed_sources.py'
SOURCES = tuple(dict.fromkeys((SELF, BATCH_READER, 'tools/reference/native_observer_build.py', 'tools/reference/cache_state_wire.py',
    'tools/reference/native_stock_build.py', 'tools/reference/runtime_source.py',
    'tools/reference/capture_process.py', 'tools/reference/capture_s05_cache_evidence.py',
    'tools/reference/observe_s05_cache.py', str(observer.PROBE),
    *(str(Path(module.__file__).relative_to(ROOT)) for module in MODULES.values()),
    *(path for module in MODULES.values() for path in
      getattr(module, 'SOURCES', getattr(module, 'boundary', module).__dict__.get('SOURCES', ()))))))
PROFILES = [(suite, role, repeat) for suite in previous.SUITES for role in ('stock', 'observer') for repeat in ('a', 'b')]
SCOPE = dict(client_transport='Udp', upstream_transports=['Udp', 'Tcp-fallback'], validation=False,
             features=['tdns-resolver/fixture-roots'], representative_load=False, performance_credit=False,
             wire_evidence='typed headers/questions/A/OPT and retained-packet digests',
             accepted_mcdc_pairs=0, independent_review='pending', integrated_acceptance=False)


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
        require(all(stock.sha(ROOT / path) == digest for path, digest in result.items()),
                'cache refresh producer source changed or is uncommitted')
    return result


def rendered(build):
    commit = build['stock']['source_commit']
    return observer.overlay(committed(commit, observer.POOL).decode(), committed(commit, observer.PROBE).decode()).encode()


def project(suite, report):
    """Publish parsed packet fields and digests while retaining typed replies."""
    result = copy.deepcopy(report)
    if suite in ('explicit_0net', 'ecs_benchmark_source', 'ecs_benchmark_distinct'):
        wire = result['result']['wire']
        for key in ('client_queries', 'client_replies'): wire[key] = [packet.describe(raw) for raw in wire[key]]
        for key in ('query', 'response'): wire['peer'][key + '_packet'] = packet.describe(wire['peer'].pop(key + '_hex'))
    if suite == 'udp_late':
        for row in result['rows']:
            for injected in row['injections']:
                injected['wire_sha256'] = hashlib.sha256(bytes.fromhex(injected.pop('wire_hex'))).hexdigest()
    elif suite == 'stale_broad_fallback':
        for row in result['result']['rows']:
            wire = row.pop('peer_response_hex')
            row['peer_response_sha256'] = None if wire is None else hashlib.sha256(bytes.fromhex(wire)).hexdigest()
    return result


def checker_report(suite, report):
    """Validate input digests and present parsed packet fields to legacy checks."""
    result = copy.deepcopy(report)
    module = MODULES[suite]
    if suite in ('explicit_0net', 'ecs_benchmark_source', 'ecs_benchmark_distinct'):
        wire = result['result']['wire']
        for key in ('client_queries', 'client_replies'): wire[key] = [packet.semantic_wire(value) for value in wire[key]]
        for key in ('query', 'response'): wire['peer'][key + '_hex'] = packet.semantic_wire(wire['peer'].pop(key + '_packet'))
    if suite == 'udp_late':
        spec, _ = module.original_fixture()
        require(len(result['rows']) == len(spec['scenarios']), 'cache refresh late-UDP input schedule differs')
        for row, scenario in zip(result['rows'], spec['scenarios'], strict=True):
            expected = module.canonical_injections(spec, scenario)
            digests = [dict(kind=item['kind'], wire_sha256=hashlib.sha256(bytes.fromhex(item['wire_hex'])).hexdigest())
                       for item in expected]
            require(same(row['injections'], digests), 'cache refresh late-UDP synthetic input digest differs')
            row['injections'] = expected
    elif suite == 'stale_broad_fallback':
        spec, original = module.fixture()
        require(len(result['result']['rows']) == len(spec['steps']), 'cache refresh broad input schedule differs')
        for index, row in enumerate(result['result']['rows']):
            digest = row.pop('peer_response_sha256')
            expected = original['result']['rows'][index]['peer']['response_hex']
            require(digest is None or digest == hashlib.sha256(bytes.fromhex(expected)).hexdigest(),
                    'cache refresh broad synthetic input digest differs')
            row['peer_response_hex'] = None if digest is None else expected
    return result


def paths(work):
    return {key: Path(value) for key, value in json.loads((work / 'paths.json').read_bytes()).items()}


def checked_build(work):
    build = json.loads((work / 'build-record.json').read_bytes())
    validate_build(build)
    require(same(stock.audit(paths(work)['stock']), build['stock']), 'cache refresh stock parent changed')
    return build


def validate_build(build, *, current=True):
    require(type(current) is bool, 'cache refresh qualification mode must be boolean')
    require(type(build) is dict, 'cache refresh build schema differs')
    require(build['source_sha256'] == sources(build['producer_commit'], current=current, schema=build.get('schema')),
            'cache refresh source manifest differs')
    validate_runtime_source(build['runtime_source'], ROOT, build['producer_commit'], require_current=current)
    stock.validate(build['stock'], require_current=current)
    require(same(build['runtime_source'], build['stock']['runtime_source']) and
            build['observer']['path'] == str(observer.POOL), 'cache refresh runtime or overlay path differs')
    observer_build.validate(ROOT, build['observer'], build['stock'], rendered(build), current=current)


def prepare(work, ordinary_folder, target):
    require(not work.exists(), 'do not overwrite a cache refresh preparation')
    ordinary = stock.audit(ordinary_folder)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    manifest = sources(commit, current=True); runtime = capture_runtime_source(ROOT, commit)
    require(same(runtime, ordinary['runtime_source']), 'cache refresh stock runtime differs')
    work.mkdir(parents=True)
    (work / 'paths.json').write_text(json.dumps(dict(stock=str(ordinary_folder), target=str(target)), indent=2) + '\n')
    build = dict(schema=2, producer_commit=commit, source_sha256=manifest, runtime_source=runtime, stock=ordinary)
    build['observer'] = observer_build.build(ROOT, work / 'observer', target, ordinary, observer.POOL, rendered(build))
    (work / 'build-record.json').write_text(json.dumps(build, indent=2) + '\n')
    checked_build(work)


def worker(work, suite, role, repeat):
    outer = os.environ['TDNS_CACHE_REFRESH_PARENT_NETNS']; namespace = os.readlink('/proc/self/ns/net')
    require(namespace != outer and [r['ifname'] for r in json.loads(subprocess.check_output(['ip', '-j', 'link']))] == ['lo'] and
            all(json.loads(subprocess.check_output(['ip', '-j', family, 'route'])) == [] for family in ('-4', '-6')),
            'cache refresh worker is not loopback isolated')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    if suite in ('ecs_benchmark_source', 'ecs_benchmark_distinct'):
        for address in ('198.18.0.31', '198.18.0.32', '198.19.0.33'):
            subprocess.run(['ip', 'address', 'add', address + '/32', 'dev', 'lo'], check=True)
    build = checked_build(work)
    binary = paths(work)['stock'] / 'tdnsd' if role == 'stock' else work / 'observer/tdnsd'
    require(stock.sha(binary) == build[role]['binary_sha256'], 'cache refresh executable changed')
    print(json.dumps(dict(execution=dict(pid=os.getpid(), netns=namespace, parent_netns=outer))), flush=True)
    snapshot = work / f'{suite}-{role}-{repeat}.snapshots.jsonl'
    require(not snapshot.exists(), 'do not overwrite cache refresh snapshots')
    environment = os.environ | dict(TDNS_SYNTHETIC_CACHE_OBSERVATIONS=str(snapshot), TDNS_STALE_CNAME_PHASE='post_fix')
    environment.update(dict.fromkeys(previous.PARENTS, outer))
    os.execve(sys.executable, [sys.executable, '-B', MODULES[suite].__file__, str(binary)], environment)


def collect(work, workers):
    build = checked_build(work)
    # Each child records its checkout's HEAD. Fail before starting a partial
    # matrix if the build was prepared at another revision.
    require(previous.git('rev-parse', 'HEAD') == build['producer_commit'],
            'cache refresh producer moved since preparation')
    require(not (work / 'collection.json').exists(), 'do not overwrite cache refresh collection')
    def run(profile):
        suite, role, repeat = profile; log = work / f'{suite}-{role}-{repeat}.log'
        require(not log.exists(), 'do not overwrite a cache refresh trial')
        command = ['env', 'TDNS_CACHE_REFRESH_PARENT_NETNS=' + os.readlink('/proc/self/ns/net'), 'unshare', '-Urn',
                   sys.executable, '-B', str(ROOT / SELF), '--worker', str(work), suite, role, repeat]
        pid = run_trial(command, cwd=ROOT, log=log, timeout=180)
        lines = log.read_text().splitlines(); actor = json.loads(lines[0])['execution']
        require(actor['pid'] == pid and actor['netns'] != actor['parent_netns'], 'cache refresh worker identity differs')
        path = Path(lines[-1]).resolve()
        require(path.is_relative_to(ROOT / '.reference') and path.is_file(), 'cache refresh raw report missing or misplaced')
        report = json.loads(path.read_bytes()); previous.validate_wire(suite, report)
        require(report['provenance']['source_commit'] == build['producer_commit'] and
                report['provenance']['daemon_executable_sha256'] == build[role]['binary_sha256'],
                'cache refresh report source or executable differs')
        snapshot = work / f'{suite}-{role}-{repeat}.snapshots.jsonl'
        rows = [json.loads(line) for line in snapshot.read_text().splitlines()] if snapshot.exists() else []
        if role == 'observer': previous.validate_suite(suite, rows, report)
        else: require(not rows, 'stock daemon emitted cache snapshots')
        print('Captured', suite, role, repeat, flush=True)
        return dict(suite=suite, role=role, repeat=repeat, execution=actor, exit_code=0, report_path=str(path),
                    report_sha256=stock.sha(path), worker_log_sha256=stock.sha(log),
                    snapshot_sha256=stock.sha(snapshot) if snapshot.exists() else None, report=report, snapshots=rows)
    rows = collect_profiles(PROFILES, run, workers)
    (work / 'collection.json').write_text(json.dumps(dict(producer_commit=build['producer_commit'], runs=rows), indent=2) + '\n')


def validate(report, *, current=True):
    require(type(report) is dict and type(report.get('schema')) is int and report['schema'] == 1 and
            same(report['scope'], SCOPE), 'cache refresh schema or scope differs')
    build = report['build']; validate_build(build, current=current)
    require([(r['suite'], r['role'], r['repeat']) for r in report['runs']] == PROFILES, 'cache refresh trial schedule differs')
    all_pids = []
    for row in report['runs']:
        actor = row['execution']
        require(type(actor['pid']) is int and actor['pid'] > 0 and actor['netns'] != actor['parent_netns'] and
                all(type(actor[k]) is str and re.fullmatch(r'net:\[\d+\]', actor[k]) for k in ('netns', 'parent_netns')) and
                type(row['exit_code']) is int and row['exit_code'] == 0, 'cache refresh execution witness differs')
        typed = checker_report(row['suite'], row['report'])
        previous.validate_wire(row['suite'], typed, current=current)
        require(typed['provenance']['source_commit'] == build['producer_commit'] and
                typed['provenance']['daemon_executable_sha256'] == build[row['role']]['binary_sha256'],
                'cache refresh leaf source or executable differs')
        require(hashlib.sha256((json.dumps(row['report'], indent=2) + '\n').encode()).hexdigest() == row['published_report_sha256'] and
                re.fullmatch('[a-f0-9]{64}', row['report_sha256']) is not None,
                'cache refresh typed report digest differs')
        ids = typed.get('process_ids', [typed.get('process_id')])
        require(all(type(pid) is int and pid > 0 for pid in ids), 'cache refresh daemon identity missing')
        all_pids.extend([actor['pid'], *ids])
        if row['role'] == 'observer':
            previous.validate_suite(row['suite'], row['snapshots'], typed)
            require(all(entry['validating'] is False for snapshot in row['snapshots'] for entry in snapshot['entries']),
                    'cache refresh nonvalidating scope changed')
            require(previous.controls(row['snapshots']) == report['controls_rejected'], 'cache refresh snapshot controls differ')
        else: require(row['snapshots'] == [] and row['snapshot_sha256'] is None, 'stock emitted cache snapshots')
    require(len(all_pids) == len(set(all_pids)), 'cache refresh process identity reused')
    for suite in previous.SUITES:
        rows = [r for r in report['runs'] if r['suite'] == suite]
        for row in rows[1:]: previous.same_outcomes(rows[0]['report'], row['report'])
    require(all(word not in json.dumps(report) for word in ('"wire_hex"', '"query_hex"', '"response_hex"',
            '"peer_response_hex"', '/home/', '/mnt/')), 'cache refresh public report contains packets or private paths')
    return len(previous.SUITES)


def build_report(work):
    build = checked_build(work)
    observer_build.audit(ROOT, work / 'observer', build['observer'], build['stock'], rendered(build))
    collection = json.loads((work / 'collection.json').read_bytes())
    require(collection['producer_commit'] == build['producer_commit'], 'cache refresh collection source differs')
    output = []
    for row in collection['runs']:
        suite, role, repeat = row['suite'], row['role'], row['repeat']
        path = Path(row['report_path']); log = work / f'{suite}-{role}-{repeat}.log'
        lines = log.read_text().splitlines()
        require(stock.sha(path) == row['report_sha256'] and same(json.loads(path.read_bytes()), row['report']) and
                stock.sha(log) == row['worker_log_sha256'] and json.loads(lines[0]) == dict(execution=row['execution']) and
                Path(lines[-1]).resolve() == path, 'cache refresh retained report or worker log changed')
        snapshot = work / f'{suite}-{role}-{repeat}.snapshots.jsonl'
        actual = [json.loads(line) for line in snapshot.read_text().splitlines()] if snapshot.exists() else []
        require(same(actual, row['snapshots']) and
                (stock.sha(snapshot) if snapshot.exists() else None) == row['snapshot_sha256'],
                'cache refresh retained snapshots changed')
        previous.validate_wire(suite, row['report'])
        projected = project(suite, row['report'])
        output.append({**{k: v for k, v in row.items() if k != 'report_path'}, 'report': projected,
                       'published_report_sha256': hashlib.sha256((json.dumps(projected, indent=2) + '\n').encode()).hexdigest()})
    sample = next(row['snapshots'] for row in output if row['role'] == 'observer')
    report = dict(schema=1, scope=SCOPE, build=build, runs=output, controls_rejected=previous.controls(sample))
    validate(report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--prepare', type=Path); mode.add_argument('--collect', type=Path)
    mode.add_argument('--worker', nargs=4); mode.add_argument('--build-report', type=Path)
    parser.add_argument('--stock', type=Path); parser.add_argument('--target', type=Path)
    parser.add_argument('--workers', type=int, default=1,
                        help='parallel trials (default 1 to isolate short stale-response deadlines)')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.worker: worker(Path(args.worker[0]), *args.worker[1:])
    elif args.prepare:
        require(args.stock is not None and args.target is not None, 'supply a retained stock parent and task-owned target')
        prepare(args.prepare.resolve(), args.stock.resolve(), args.target.resolve())
    elif args.collect: collect(args.collect.resolve(), args.workers)
    else:
        require(args.output is not None and not args.output.exists(), 'supply a new cache refresh report path')
        report = build_report(args.build_report.resolve())
        args.output.write_text(json.dumps(report, indent=2) + '\n')
        print(validate(report), 'cache-state suites verified; independent review pending.')
