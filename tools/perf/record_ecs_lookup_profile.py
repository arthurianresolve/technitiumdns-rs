#!/usr/bin/env python3
"""Build and record serialized dual-stack MI-028 lookup profile runs."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / 'evidence/s05/ecs-lookup-profile'
RUNTIME_SOURCE = (
    'crates/tdns-cache/src/lib.rs',
    'crates/tdns-cache/src/ecs_cache.rs',
)
VIEWS = (1, 4, 16, 64)
SCOPES = (1, 2, 4, 16, 64)
FAMILIES = ('ipv4', 'ipv6')
HEADER = (
    'schema=2,tool=std::time::Instant,family,views,scopes_per_view,entries,'
    'iterations,samples,sample_ns_per_lookup,median_ns_per_lookup'
)
BUILD_COMMAND = [
    'cargo', '+1.99.1', 'build', '--release', '-p', 'tdns-cache', '--locked', '--offline',
]
RUSTC_COMMAND = [
    'rustc', '+1.99.1', '--edition', '2024', '-O', '-D', 'warnings',
    'tools/perf/ecs_lookup.rs', '-L', 'dependency=target/release/deps',
    '--extern', 'tdns_cache=target/release/libtdns_cache.rlib',
    '-o', 'target/release/ecs-lookup-profile',
]
EXECUTION_COMMAND = ['target/release/ecs-lookup-profile']


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run(command: list[str], *, capture: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        command, cwd=ROOT, check=False,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def git_text(*args: str) -> str:
    result = subprocess.run(
        ['git', *args], cwd=ROOT, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return result.stdout.decode().strip()


def tracked_runtime_sources(base: str) -> dict[str, str]:
    digests = {}
    for path in RUNTIME_SOURCE:
        source = (ROOT / path).read_bytes()
        pinned = subprocess.run(
            ['git', 'show', f'{base}:{path}'], cwd=ROOT, check=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ).stdout
        if source != pinned:
            raise ValueError(f'runtime source has uncommitted changes: {path}')
        digests[path] = sha256(source)
    return digests


def host_facts() -> dict:
    cpu = platform.processor() or 'unavailable'
    try:
        for line in Path('/proc/cpuinfo').read_text().splitlines():
            if line.lower().startswith(('model name', 'hardware')):
                cpu = line.split(':', 1)[1].strip()
                break
    except OSError:
        pass

    governor_path = Path('/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor')
    try:
        governor = governor_path.read_text().strip()
    except OSError:
        governor = 'unavailable in guest'

    virtualization = run(['systemd-detect-virt', '--vm'])
    virtualized_as = (
        virtualization.stdout.decode().strip()
        if virtualization.returncode == 0 else 'unknown'
    )
    return {
        'os': platform.platform(),
        'kernel': platform.release(),
        'architecture': platform.machine(),
        'cpu': cpu,
        'visible_cpus': os.cpu_count(),
        'virtualization': virtualized_as,
        'frequency_governor': governor,
        'energy_policy': 'unavailable in guest',
        'background_load': 'not independently controlled or recorded',
    }


def parse_run(csv_path: Path, *, family_order: tuple[str, str]) -> list[dict]:
    lines = csv_path.read_text().splitlines()
    if not lines or lines[0] != HEADER:
        raise ValueError(f'{csv_path.name}: benchmark header differs')
    rows = list(csv.reader(lines[1:], skipinitialspace=True))
    if len(rows) != len(FAMILIES) * len(VIEWS) * len(SCOPES):
        raise ValueError(f'{csv_path.name}: workload count differs')

    workloads = []
    seen = set()
    for row in rows:
        if len(row) != 8:
            raise ValueError(f'{csv_path.name}: malformed workload row')
        family = row[0]
        views, scopes, entries, iterations, sample_count = map(int, row[1:6])
        samples = [float(value) for value in row[6].split(';')]
        median = float(row[7])
        key = (family, views, scopes)
        if (family not in FAMILIES or views not in VIEWS or scopes not in SCOPES
                or key in seen or entries != views * scopes or iterations != 500_000
                or sample_count != 7 or len(samples) != sample_count
                or not all(math.isfinite(value) and value > 0 for value in samples)
                or samples != sorted(samples) or median != samples[sample_count // 2]):
            raise ValueError(f'{csv_path.name}: invalid workload {key}')
        seen.add(key)
        workloads.append({
            'family': family,
            'views': views,
            'scopes_per_view': scopes,
            'entries': entries,
            'iterations': iterations,
            'sample_count': sample_count,
            'sample_ns_per_lookup': samples,
            'median_ns_per_lookup': median,
        })
    expected = {
        (family, views, scopes)
        for family in FAMILIES for views in VIEWS for scopes in SCOPES
    }
    if seen != expected:
        raise ValueError(f'{csv_path.name}: incomplete workload grid')
    observed_order = tuple(dict.fromkeys(row['family'] for row in workloads))
    if observed_order != family_order:
        raise ValueError(f'{csv_path.name}: family order differs')
    return workloads


def capture_process(
    name: str,
    binary: Path,
    capture_dir: Path,
    *,
    reverse_families: bool,
) -> dict:
    csv_path = capture_dir / f'{name}.csv'
    stderr_path = capture_dir / f'{name}.stderr'
    command = [str(binary)]
    if reverse_families:
        command.append('--reverse-families')
    with csv_path.open('wb') as stdout, stderr_path.open('wb') as stderr:
        result = subprocess.run(
            command, cwd=ROOT, stdout=stdout, stderr=stderr, check=False,
        )
    return {
        'command': [Path(command[0]).relative_to(ROOT).as_posix(), *command[1:]],
        'family_order': ['ipv6', 'ipv4'] if reverse_families else ['ipv4', 'ipv6'],
        'raw_csv': csv_path.relative_to(ROOT).as_posix(),
        'raw_csv_sha256': sha256(csv_path.read_bytes()),
        'stderr': stderr_path.relative_to(ROOT).as_posix(),
        'stderr_sha256': sha256(stderr_path.read_bytes()),
        'native_exit_code': result.returncode,
        'binary_sha256': sha256(binary.read_bytes()),
        'workloads': parse_run(
            csv_path,
            family_order=('ipv6', 'ipv4') if reverse_families else ('ipv4', 'ipv6'),
        ) if result.returncode == 0 else [],
    }


def atomic_report_write(path: Path, report: dict) -> None:
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode='w', encoding='utf-8', dir=path.parent,
            prefix=f'.{path.name}.', suffix='.tmp', delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)
            temporary.write(json.dumps(report, indent=2) + '\n')
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def main() -> int:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    base = git_text('rev-parse', 'HEAD')
    runtime_digests = tracked_runtime_sources(base)
    benchmark_path = ROOT / 'tools/perf/ecs_lookup.rs'
    manifest_path = ROOT / 'crates/tdns-cache/Cargo.toml'
    lockfile_path = ROOT / 'Cargo.lock'

    capture_dir = Path(tempfile.mkdtemp(prefix=f'capture-{base[:8]}-', dir=OUTPUT))

    build_stdout_path = capture_dir / 'build.stdout'
    build_stderr_path = capture_dir / 'build.stderr'
    with build_stdout_path.open('wb') as stdout, build_stderr_path.open('wb') as stderr:
        build = subprocess.run(BUILD_COMMAND, cwd=ROOT, stdout=stdout, stderr=stderr, check=False)
        if build.returncode == 0:
            compile_result = subprocess.run(
                RUSTC_COMMAND, cwd=ROOT, stdout=stdout, stderr=stderr, check=False,
            )
        else:
            compile_result = None
    if build.returncode != 0 or compile_result is None or compile_result.returncode != 0:
        exit_code = build.returncode if build.returncode != 0 else compile_result.returncode
        print(f'benchmark build failed with exit {exit_code}', file=sys.stderr)
        return exit_code or 1

    binary = ROOT / Path(*EXECUTION_COMMAND[0].split('/'))
    if not binary.is_file():
        print('benchmark executable is missing after a successful build', file=sys.stderr)
        return 1

    runs = {
        'run-a': capture_process('run-a', binary, capture_dir, reverse_families=False),
        'run-b': capture_process('run-b', binary, capture_dir, reverse_families=True),
    }
    if any(record['native_exit_code'] != 0 for record in runs.values()):
        print('one or more benchmark processes failed; raw logs were retained', file=sys.stderr)
        return 1

    build_stdout = build_stdout_path.read_bytes()
    build_stderr = build_stderr_path.read_bytes()
    build_record = {
        'command': ' '.join(BUILD_COMMAND + ['&&'] + RUSTC_COMMAND),
        'exit_code': build.returncode,
        'execution_command': EXECUTION_COMMAND[0],
        'profile': 'optimized release profile',
        'stdout': build_stdout_path.relative_to(ROOT).as_posix(),
        'stdout_sha256': sha256(build_stdout),
        'stderr': build_stderr_path.relative_to(ROOT).as_posix(),
        'stderr_sha256': sha256(build_stderr),
        'lockfile_sha256': sha256(lockfile_path.read_bytes()),
        'benchmark_source': {
            'path': benchmark_path.relative_to(ROOT).as_posix(),
            'sha256': sha256(benchmark_path.read_bytes()),
        },
        'manifest': {
            'path': manifest_path.relative_to(ROOT).as_posix(),
            'sha256': sha256(manifest_path.read_bytes()),
        },
        'runtime_source_sha256': runtime_digests,
        'artifact': {
            'path': binary.relative_to(ROOT).as_posix(),
            'sha256': sha256(binary.read_bytes()),
        },
    }

    by_run = {
        name: {
            (row['family'], row['views'], row['scopes_per_view']): row
            for row in record['workloads']
        }
        for name, record in runs.items()
    }
    summary = []
    for family in FAMILIES:
        for views in VIEWS:
            for scopes in SCOPES:
                key = (family, views, scopes)
                medians = [by_run[name][key]['median_ns_per_lookup'] for name in runs]
                summary.append({
                    'family': family,
                    'views': views,
                    'scopes_per_view': scopes,
                    'total_entries': views * scopes,
                    'process_medians_ns_per_lookup': medians,
                    'process_median_range_ns_per_lookup': [min(medians), max(medians)],
                })

    rustc = run(['rustc', '+1.99.1', '-V'])
    if rustc.returncode != 0:
        raise ValueError(f'Rust 1.99.1 version query failed with exit {rustc.returncode}')

    report = {
        'schema': 2,
        'case_id': 'S05-ECS-001',
        'material_improvement': 'MI-028',
        'scope': 'synthetic current-implementation microbenchmark; ECS cache lookup only',
        'base_commit': base,
        'candidate_state': 'dual-stack benchmark and evidence run against the committed cache runtime',
        'runtime_source_sha256': runtime_digests,
        'host': host_facts(),
        'toolchain': rustc.stdout.decode().strip(),
        'build': build_record,
        'method': {
            'address_families': list(FAMILIES),
            'view_counts': list(VIEWS),
            'scopes_per_view': list(SCOPES),
            'iterations_per_sample': 500_000,
            'warmup_samples_per_workload': 2,
            'timed_samples_per_workload_per_process': 7,
            'independent_process_runs': 2,
            'run_order': ['run-a', 'run-b'],
            'family_order_by_run': {
                name: record['family_order'] for name, record in runs.items()
            },
            'execution': 'serialized fresh processes; no candidate implementation was compared',
            'query': 'each iteration cycles through isolated policy-view keys and selects a client in the final family-specific ECS prefix',
            'correctness': 'every timed lookup must select the final retained scope for the selected policy view and address family; each sample validates its checksum',
            'metric': 'wall-clock nanoseconds per ScopedCache::lookup; includes namespace HashMap lookup and linear ECS-scope scan',
            'instrumentation': 'std::time::Instant; no profiler or allocation counter',
        },
        'runs': runs,
        'summary': summary,
        'interpretation': {
            'observed': 'Cost by family follows retained scopes per key more strongly than view count in this synthetic workload; family results remain separate.',
            'decision': 'Do not add a prefix index from this evidence. The shared VM is noisy, and the synthetic workload does not establish production scope cardinality or query mix.',
            'limitations': [
                'No benchmark-only prefix-index candidate or equivalent insertion, expiry, churn or memory cost was measured.',
                'No workload-derived distributions for scopes per key, view count, query rate or cache churn are available.',
                'The VM does not expose a complete CPU power policy and background load was not controlled.',
                'No production throughput, tail-latency, memory-saving or performance-improvement claim is made.',
            ],
            'next_evidence': 'Use representative daemon distributions and compare the current selector with an isolated prefix-index candidate only if the measured lookup cost is operationally material.',
        },
        'recorded_at_utc': datetime.now(timezone.utc).isoformat(),
    }
    report_path = OUTPUT / 'report.json'
    atomic_report_write(report_path, report)
    print(json.dumps({
        'base_commit': base,
        'workloads_per_run': len(summary),
        'independent_process_runs': len(runs),
        'report': report_path.relative_to(ROOT).as_posix(),
    }, indent=2))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as error:
        print(f'cannot record ECS lookup profile: {error}', file=sys.stderr)
        raise SystemExit(1)
