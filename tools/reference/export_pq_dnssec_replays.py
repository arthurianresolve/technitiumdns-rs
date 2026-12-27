"""Publish two isolated PQ DNSSEC daemon runs as source-bound evidence."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from compare_pq_policy import verify_loopback_namespace, verify_probe_source
from compare_pq_policy import validate_summary as validate_policy_summary
from compare_pq_policy import verify_record as verify_policy_record
from runtime_source import capture_runtime_source, validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
POLICY_CASE = 'S05-PQ-DNSSEC-002'
ALGORITHM_CASE = 'S05-PQ-DNSSEC-001'
RUN_DIGESTS = ('test_binary_sha256', 'daemon_binary_sha256', 'peer_binary_sha256')
PROBE_PATHS = (
    'tools/resolver-spike/Cargo.toml', 'tools/resolver-spike/Cargo.lock',
    'tools/resolver-spike/src',
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git(root, *args):
    return subprocess.check_output(['git', *args], cwd=root, text=True).strip()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def canonical_summary(summary):
    return json.dumps(summary, separators=(',', ':'), sort_keys=True).encode()


def verify_summary_digest(report):
    summary = report.get('summary')
    require(isinstance(summary, dict), 'PQ DNSSEC replay summary is missing')
    require(report.get('replay_summary_sha256') == digest(canonical_summary(summary)),
            'PQ DNSSEC replay summary digest changed')


def verify_algorithm_cases(summary):
    cases = summary.get('cases')
    require(isinstance(cases, list) and len(cases) == 42
            and all(isinstance(row, dict) and isinstance(row.get('workload'), str) and row['workload']
                    for row in cases)
            and len({row['workload'] for row in cases}) == 42,
            'algorithm replay must contain 42 distinct workloads')


def valid_digest(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def verify_algorithm_record(path, digest, commit, *, require_current):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('S05 MTL DNSSEC candidate summary changed')
    report = json.loads(raw)
    summary = report['summary']
    if report.get('replay_summary_sha256') is not None:
        verify_summary_digest(report)
    elif require_current:
        raise ValueError('S05 current MTL DNSSEC replay summary digest is missing')
    verify_algorithm_cases(summary)
    runs = report['runs']
    require(len(runs) == 2 and all(type(run.get('test_process')) is int
                                   and run['test_process'] > 0 for run in runs)
            and runs[0]['test_process'] != runs[1]['test_process'],
            'PQ DNSSEC evidence requires two distinct test processes')
    if (summary['case'] != ALGORITHM_CASE
            or summary['source_commit'] != commit
            or subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                              cwd=ROOT, check=False).returncode != 0):
        raise ValueError('S05 MTL DNSSEC case or source changed')
    if require_current or 'probe_source' in report:
        verify_probe_source(report.get('probe_source'), ROOT, commit, require_current=require_current)
    validate_runtime_source(report['runtime_source'], ROOT, commit,
                            require_current=require_current)
    lock_digest = hashlib.sha256(subprocess.check_output(
        ['git', 'show', f'{commit}:Cargo.lock'], cwd=ROOT)).hexdigest()
    for run in runs:
        verify_loopback_namespace(run.get('network_namespace'))
        if (run.get('case') != ALGORITHM_CASE or run['source_commit'] != commit
                or not run['rustc'].startswith('rustc 1.99.1 ')
                or run['cargo_lock_sha256'] != lock_digest
                or any(not valid_digest(run.get(key)) or run[key] != summary.get(key)
                       for key in RUN_DIGESTS)):
            raise ValueError('S05 MTL DNSSEC run identity or isolation changed')
    return summary


def load_pair(run_dirs, case):
    require(len(run_dirs) == 2, 'exactly two run directories are required')
    manifests = []
    summaries = []
    for run_dir in run_dirs:
        run_dir = Path(run_dir)
        manifests.append(json.loads((run_dir / 'run.json').read_bytes()))
        summaries.append(json.loads((run_dir / 'summary.json').read_bytes()))

    summary = summaries[0]
    require(summaries[1] == summary,
            'isolated PQ DNSSEC runs produced different typed summaries')
    require(summary.get('case') == case,
            'PQ DNSSEC summary case identity changed')
    commit = summary.get('source_commit')
    require(isinstance(commit, str) and re.fullmatch(r'[0-9a-f]{40}', commit),
            'PQ DNSSEC summary source commit is invalid')

    processes = set()
    first_digests = None
    lock_digest = None
    for manifest in manifests:
        require(manifest.get('case') == case and manifest.get('source_commit') == commit,
                'PQ DNSSEC run identity or source commit differs from summary')
        process = manifest.get('test_process')
        require(type(process) is int and process > 0 and process not in processes,
                'PQ DNSSEC evidence requires two distinct test processes')
        processes.add(process)
        rustc = manifest.get('rustc')
        require(isinstance(rustc, str) and rustc.startswith('rustc 1.99.1 '),
                'PQ DNSSEC replay did not use Rust 1.99.1')
        current_digests = tuple(manifest.get(key) for key in RUN_DIGESTS)
        require(all(valid_digest(value) for value in current_digests),
                'PQ DNSSEC executable digest is missing or malformed')
        require(first_digests is None or current_digests == first_digests,
                'PQ DNSSEC repeated executable identities differ')
        first_digests = current_digests
        current_lock = manifest.get('cargo_lock_sha256')
        require(isinstance(current_lock, str) and re.fullmatch(r'[0-9a-f]{64}', current_lock),
                'PQ DNSSEC Cargo.lock digest is missing or malformed')
        require(lock_digest is None or current_lock == lock_digest,
                'PQ DNSSEC repeated Cargo.lock identities differ')
        lock_digest = current_lock
        verify_loopback_namespace(manifest.get('network_namespace'))
    return summary, manifests


def source_metadata(root, commit):
    require(git(root, 'rev-parse', 'HEAD') == commit,
            'PQ DNSSEC evidence must be exported at its measured HEAD')
    runtime_source = capture_runtime_source(root, commit)
    dirty = subprocess.check_output(
        ['git', 'status', '--porcelain', '--untracked-files=all', '--', *PROBE_PATHS],
        cwd=root, text=True).strip()
    require(not dirty, 'PQ DNSSEC synthetic peer source is dirty or untracked')
    lock = subprocess.check_output(
        ['git', 'show', f'{commit}:tools/resolver-spike/Cargo.lock'], cwd=root)
    return {
        'runtime_source': runtime_source,
        'probe_source': {
            'tree': git(root, 'rev-parse', f'{commit}:tools/resolver-spike'),
            'cargo_lock_sha256': digest(lock),
        },
    }


def build_record(root, run_dirs, case):
    summary, runs = load_pair(run_dirs, case)
    commit = summary['source_commit']
    metadata = source_metadata(root, commit)

    if case == POLICY_CASE:
        validate_policy_summary(summary)
        report = {
            'schema': 2,
            'summary': summary,
            'runs': runs,
            **metadata,
        }
        report['replay_summary_sha256'] = digest(canonical_summary(summary))
        verify_policy_record(report, root)
        return report

    require(case == ALGORITHM_CASE, 'unsupported PQ DNSSEC case')
    verify_algorithm_cases(summary)
    for key in RUN_DIGESTS:
        summary[key] = runs[0][key]
    report = {
        'summary': summary,
        'runs': runs,
        **metadata,
        'replay_summary_sha256': digest(canonical_summary(summary)),
    }
    verify_summary_digest(report)
    return report


def write_record(path, report):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f'.{path.name}.',
                                     delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--policy-run-a', required=True, type=Path)
    parser.add_argument('--policy-run-b', required=True, type=Path)
    parser.add_argument('--algorithm-run-a', required=True, type=Path)
    parser.add_argument('--algorithm-run-b', required=True, type=Path)
    parser.add_argument('--policy-output', type=Path)
    parser.add_argument('--algorithm-output', type=Path)
    args = parser.parse_args(argv)

    commit = git(ROOT, 'rev-parse', 'HEAD')
    short = commit[:7]
    policy_path = args.policy_output or ROOT / 'evidence/s05' / f'pq-dnssec-policy-{short}.json'
    algorithm_path = args.algorithm_output or ROOT / 'evidence/s05' / f'pq-dnssec-algorithms-{short}.json'
    policy = build_record(ROOT, (args.policy_run_a, args.policy_run_b), POLICY_CASE)
    algorithms = build_record(ROOT, (args.algorithm_run_a, args.algorithm_run_b), ALGORITHM_CASE)
    write_record(policy_path, policy)
    write_record(algorithm_path, algorithms)
    print(f'published {policy_path}')
    print(f'published {algorithm_path}')


if __name__ == '__main__':
    main()
