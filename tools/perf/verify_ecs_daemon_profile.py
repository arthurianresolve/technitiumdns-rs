#!/usr/bin/env python3
"""Verify MI-028 live-daemon latency, cache-work and memory evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/reference'))
from compare_policy_lists import require
from runtime_qualification import qualify_runtime_source

HARNESS = 'tools/perf/ecs_daemon_profile.py'
DEFAULT_REPORT = ROOT / 'evidence/s05/ecs-daemon-profile/report.json'
DEFAULT_BINARY = ROOT / 'target/release/tdnsd'
VIEWS = (1, 4, 16, 64)
SCOPES = (1, 2, 4, 16, 64)
FAMILIES = ('ipv4', 'ipv6')
WARM_REPEATS = 4
MIXED_WAVES = 10
CHURN_PER_VIEW = 8


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rank(samples: list[int], fraction: float) -> int:
    return sorted(samples)[math.ceil(len(samples) * fraction) - 1]


def _distribution(record: dict, expected_count: int, expected_peer: int,
                  label: str) -> None:
    require(type(record) is dict, f'{label} record is missing')
    samples = record.get('latency_ns')
    require(type(samples) is list and len(samples) == expected_count
            and all(type(value) is int and value > 0 for value in samples),
            f'{label} raw latency sample count or values differ')
    require(record.get('requests') == expected_count
            and record.get('peer_queries') == expected_peer,
            f'{label} request or controlled-peer count differs')
    for name, fraction in (('p50_ns', 0.50), ('p95_ns', 0.95), ('p99_ns', 0.99)):
        require(record.get(name) == rank(samples, fraction),
                f'{label} {name} differs from raw samples')


def validate(root: Path, report_path: Path, binary_path: Path) -> dict:
    root = root.resolve()
    report_path = report_path.resolve()
    binary_path = binary_path.resolve()
    try:
        report_path.relative_to(root)
    except ValueError as error:
        raise ValueError('MI-028 report path escapes repository') from error
    require(binary_path.is_file(), 'profile binary is missing')
    require(binary_path.parent.name == 'release',
            'MI-028 evidence requires an optimized release binary')
    report = json.loads(report_path.read_bytes())
    require(report.get('schema') == 1 and report.get('case_id') == 'S05-ECS-001'
            and report.get('material_improvement') == 'MI-028', 'profile identity differs')
    commit = report['source_commit']
    require(re.fullmatch(r'[0-9a-f]{40}', commit) is not None, 'profile source commit is malformed')
    require(report['harness_sha256'] == sha256((root / HARNESS).read_bytes()),
            'MI-028 harness changed after capture')
    build = report['build']
    require(build.get('daemon_binary_sha256') == sha256(binary_path.read_bytes()),
            'MI-028 daemon binary differs from capture')
    require(build.get('command') == [
        'cargo', '+1.99.1', 'build', '--release', '--locked', '--offline',
        '-p', 'tdnsd', '--bin', 'tdnsd',
    ] and build.get('independent_release_processes') == 2,
        'MI-028 release build plan differs')
    require(build.get('cargo_lock_sha256') == sha256((root / 'Cargo.lock').read_bytes()),
            'MI-028 Cargo.lock changed after capture')
    qualify_runtime_source(report['runtime_source'], root, commit)

    method = report['method']
    require(method.get('families') == list(FAMILIES)
            and method.get('views') == list(VIEWS)
            and method.get('scopes_per_view') == list(SCOPES)
            and method.get('warm_repeats') == WARM_REPEATS
            and method.get('churn_scopes_per_view') == CHURN_PER_VIEW
            and method.get('mixed_hit_rate') ==
            '9 warm waves and one unique-scope miss wave, concurrent across policy views',
            'MI-028 workload plan differs')
    expected = {(family, views, scopes) for family in FAMILIES
                for views in VIEWS for scopes in SCOPES}
    runs = report['runs']
    require(type(runs) is list and [run.get('label') for run in runs] == ['run-a', 'run-b'],
            'MI-028 requires two independent ordered daemon processes')
    expected_orders = [list(FAMILIES), list(reversed(FAMILIES))]
    for run, family_order in zip(runs, expected_orders, strict=True):
        require(run.get('family_order') == family_order,
                'MI-028 independent process family order differs')
        require(run.get('daemon_binary_sha256') == build['daemon_binary_sha256'],
                'MI-028 runs use different daemon binaries')
        workloads = run['workloads']
        actual = {(row.get('family'), row.get('views'), row.get('scopes_per_view'))
                  for row in workloads}
        require(actual == expected and len(workloads) == len(expected),
                'MI-028 daemon workload coverage differs')
        for row in workloads:
            views, scopes = row['views'], row['scopes_per_view']
            count = views * scopes
            require(row.get('resident_scopes') == count, 'resident scope count differs')
            _distribution(row.get('cold'), count, count, 'cold')
            cold = row['cold']
            require(cold.get('hit_rate') == 0.0, 'cold cache hit rate differs')
            _distribution(row.get('warm'), count * WARM_REPEATS, 0, 'warm')
            warm = row['warm']
            require(warm.get('hit_rate') == 1.0, 'warm cache hit rate differs')
            mixed_count = views * MIXED_WAVES
            _distribution(row.get('mixed_90_percent_hit'), mixed_count, views, 'mixed')
            mixed = row['mixed_90_percent_hit']
            require(mixed.get('hit_rate') == 0.9, 'mixed 90/10 hit rate differs')
            churn_count = views * min(scopes, CHURN_PER_VIEW)
            _distribution(row.get('churn'), churn_count, churn_count, 'churn')
            require(row['churn'].get('unique_scopes_per_view') == min(scopes, CHURN_PER_VIEW),
                    'churn scope count differs')
            memory = row.get('memory_kib')
            require(type(memory) is dict and all(type(value) is int and value > 0
                    for value in memory.values()), 'MI-028 RSS samples are incomplete')
            require(memory['process_peak'] >= max(memory['before_fill_rss'],
                    memory['after_fill_rss'], memory['after_warm_rss']),
                    'process peak RSS is below a sampled resident set')
    require(report['interpretation'].get('production_claim') is False,
            'shared-host synthetic profile claims production capacity')
    return {
        'source_commit': commit,
        'workloads_per_process': len(expected),
        'independent_processes': len(runs),
        'families': list(FAMILIES),
        'view_counts': list(VIEWS),
        'scope_counts': list(SCOPES),
        'warm_hit_rate': 1.0,
        'mixed_hit_rate': 0.9,
        'raw_samples_and_peer_counts': 'passed',
        'runtime_source_binding': 'passed',
        'production_capacity_claim': False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--report', type=Path, default=DEFAULT_REPORT)
    parser.add_argument('--binary', type=Path, default=DEFAULT_BINARY)
    args = parser.parse_args()
    try:
        result = validate(args.root, args.report, args.binary)
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'MI-028 daemon profile rejected: {error}\n')
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
