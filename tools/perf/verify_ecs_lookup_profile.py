#!/usr/bin/env python3
"""Verify the retained MI-028 linear ECS lookup profile and its source binding."""

import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REPORT = ROOT / 'evidence/s05/ecs-lookup-profile/report.json'
EXPECTED_FAMILIES = ('ipv4', 'ipv6')
EXPECTED_VIEWS = (1, 4, 16, 64)
EXPECTED_SCOPES = (1, 2, 4, 16, 64)
EXPECTED_SOURCE = (
    'crates/tdns-cache/src/lib.rs',
    'crates/tdns-cache/src/ecs_cache.rs',
)
EXPECTED_BUILD_COMMAND = (
    'cargo +1.99.1 build --release -p tdns-cache --locked --offline && '
    'rustc +1.99.1 --edition 2024 -O -D warnings tools/perf/ecs_lookup.rs '
    '-L dependency=target/release/deps '
    '--extern tdns_cache=target/release/libtdns_cache.rlib '
    '-o target/release/ecs-lookup-profile'
)
EXPECTED_BENCHMARK = 'tools/perf/ecs_lookup.rs'
EXPECTED_ARTIFACT = 'target/release/ecs-lookup-profile'
EXPECTED_HEADER = (
    'schema=2,tool=std::time::Instant,family,views,scopes_per_view,entries,iterations,'
    'samples,sample_ns_per_lookup,median_ns_per_lookup'
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_bytes(root, relative):
    path = (root / relative).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as error:
        raise ValueError(f'path escapes repository: {relative}') from error
    return path.read_bytes()


def git_blob(root, revision, path):
    return subprocess.run(
        ['git', 'show', f'{revision}:{path}'], cwd=root, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout


def validate_run(root, name, run, expected, family_order):
    csv_path = run['raw_csv']
    stderr_path = run['stderr']
    raw = file_bytes(root, csv_path)
    stderr = file_bytes(root, stderr_path)
    require(sha256(raw) == run['raw_csv_sha256'], f'{name} CSV digest differs')
    require(sha256(stderr) == run['stderr_sha256'], f'{name} stderr digest differs')
    require(run.get('native_exit_code') == 0, f'{name} command did not exit successfully')
    require(re.fullmatch(r'[0-9a-f]{64}', run['binary_sha256']) is not None,
            f'{name} binary digest is malformed')

    text = raw.decode('utf-8')
    lines = text.splitlines()
    require(lines and lines[0] == EXPECTED_HEADER, f'{name} CSV header differs')
    rows = list(csv.reader(lines[1:], skipinitialspace=True))
    require(len(rows) == len(expected), f'{name} workload count differs')
    observed_family_order = list(dict.fromkeys(row[0] for row in rows))
    require(observed_family_order == family_order,
            f'{name} family order differs')
    expected_command = [EXPECTED_ARTIFACT]
    if name == 'run-b':
        expected_command.append('--reverse-families')
    require(run.get('command') == expected_command and run.get('family_order') == family_order,
            f'{name} command or family-order record differs')
    workloads = run['workloads']
    require(len(workloads) == len(expected), f'{name} recorded workload count differs')

    observed = {}
    for row in rows:
        require(len(row) == 8, f'{name} CSV row width differs')
        family = row[0]
        views, scopes, entries, iterations, samples_count = map(int, row[1:6])
        samples = [float(value) for value in row[6].split(';')]
        median = float(row[7])
        key = (family, views, scopes)
        require(key in expected and key not in observed, f'{name} has an unexpected workload')
        require(entries == views * scopes and iterations == 500_000 and samples_count == 7,
                f'{name} workload dimensions differ')
        require(len(samples) == samples_count and all(math.isfinite(value) and value > 0 for value in samples),
                f'{name} sample values are invalid')
        require(samples == sorted(samples) and median == statistics.median(samples),
                f'{name} sample order or median differs')
        observed[key] = (entries, iterations, samples, median)

    require(set(observed) == expected, f'{name} does not cover every workload')
    by_key = {
        (row['family'], row['views'], row['scopes_per_view']): row
        for row in workloads
    }
    require(set(by_key) == expected, f'{name} JSON workload keys differ')
    for key, (entries, iterations, samples, median) in observed.items():
        row = by_key[key]
        require(row['entries'] == entries and row['iterations'] == iterations
                and row['sample_count'] == len(samples)
                and row['sample_ns_per_lookup'] == samples
                and row['median_ns_per_lookup'] == median,
                f'{name} JSON and CSV differ for {key}')
    return by_key


def validate(root, report_path):
    root = root.resolve()
    report_path = report_path.resolve()
    try:
        report_path.relative_to(root)
    except ValueError as error:
        raise ValueError('report path escapes repository') from error
    report = json.loads(report_path.read_bytes())
    require(report.get('schema') == 2 and report.get('case_id') == 'S05-ECS-001'
            and report.get('material_improvement') == 'MI-028', 'profile identity differs')
    base = report['base_commit']
    require(re.fullmatch(r'[0-9a-f]{40}', base) is not None, 'base commit is malformed')

    source_digests = report['runtime_source_sha256']
    build = report['build']
    require(set(source_digests) == set(EXPECTED_SOURCE), 'runtime source inventory differs')
    for path in EXPECTED_SOURCE:
        baseline = git_blob(root, base, path)
        current = file_bytes(root, path)
        digest = source_digests[path]
        require(sha256(baseline) == digest and sha256(current) == digest,
                f'runtime source differs from profile base: {path}')

    benchmark = build['benchmark_source']
    manifest = build['manifest']
    require(benchmark['path'] == EXPECTED_BENCHMARK
            and sha256(file_bytes(root, benchmark['path'])) == benchmark['sha256'],
            'benchmark source digest differs')
    require(manifest['path'] == 'crates/tdns-cache/Cargo.toml'
            and sha256(file_bytes(root, manifest['path'])) == manifest['sha256'],
            'Cargo manifest digest differs')
    require(sha256(file_bytes(root, 'Cargo.lock')) == build['lockfile_sha256'],
            'Cargo.lock digest differs')
    require(build['runtime_source_sha256'] == source_digests,
            'build and report source bindings differ')
    require(build['command'] == EXPECTED_BUILD_COMMAND
            and build['execution_command'] == EXPECTED_ARTIFACT
            and build['profile'] == 'optimized release profile'
            and build['exit_code'] == 0, 'profile build settings or exit status differ')
    for label in ('stdout', 'stderr'):
        path = build[label]
        digest = build[f'{label}_sha256']
        require(sha256(file_bytes(root, path)) == digest,
                f'benchmark build {label} digest differs')

    method = report['method']
    require(method['address_families'] == list(EXPECTED_FAMILIES),
            'profile address-family coverage differs')
    require(method['view_counts'] == list(EXPECTED_VIEWS)
            and method['scopes_per_view'] == list(EXPECTED_SCOPES)
            and method['iterations_per_sample'] == 500_000
            and method['warmup_samples_per_workload'] == 2
            and method['timed_samples_per_workload_per_process'] == 7
            and method['independent_process_runs'] == 2
            and method['run_order'] == ['run-a', 'run-b']
            and method['execution'] == 'serialized fresh processes; no candidate implementation was compared',
            'profile workload or sampling plan differs')

    expected = {
        (family, views, scopes)
        for family in EXPECTED_FAMILIES
        for views in EXPECTED_VIEWS
        for scopes in EXPECTED_SCOPES
    }
    runs = report['runs']
    require(set(runs) == {'run-a', 'run-b'}, 'profile must contain two independent runs')
    family_orders = {
        'run-a': ['ipv4', 'ipv6'],
        'run-b': ['ipv6', 'ipv4'],
    }
    require(report['method']['family_order_by_run'] == family_orders,
            'profile family-order plan differs')
    results = {
        name: validate_run(root, name, runs[name], expected, family_orders[name])
        for name in ('run-a', 'run-b')
    }
    require(runs['run-a']['binary_sha256'] == runs['run-b']['binary_sha256']
            == build['artifact']['sha256'], 'runs do not use the same release binary')
    require(build['artifact']['path'] == EXPECTED_ARTIFACT
            and re.fullmatch(r'[0-9a-f]{64}', build['artifact']['sha256']) is not None,
            'release artifact path differs')

    summary = report['summary']
    require(len(summary) == len(expected), 'summary workload count differs')
    for row in summary:
        require(row['family'] in EXPECTED_FAMILIES, 'summary has an unexpected address family')
        key = (row['family'], row['views'], row['scopes_per_view'])
        require(key in expected, 'summary has an unexpected workload')
        medians = [results[name][key]['median_ns_per_lookup'] for name in ('run-a', 'run-b')]
        require(row['total_entries'] == key[1] * key[2]
                and row['process_medians_ns_per_lookup'] == medians
                and row['process_median_range_ns_per_lookup'] == [min(medians), max(medians)],
                f'process summary differs for {key}')
    require({(row['family'], row['views'], row['scopes_per_view']) for row in summary} == expected,
            'summary does not cover every workload')
    return {
        'base_commit': base,
        'address_families': list(EXPECTED_FAMILIES),
        'workloads_per_run': len(expected),
        'independent_process_runs': len(runs),
        'timed_samples_per_workload_per_process': 7,
        'runtime_source_binding': 'passed',
        'raw_artifacts_and_summaries': 'passed',
        'decision': report['interpretation']['decision'],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--report', type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args()
    try:
        result = validate(args.root, args.report)
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'ECS lookup profile rejected: {error}\n')
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
