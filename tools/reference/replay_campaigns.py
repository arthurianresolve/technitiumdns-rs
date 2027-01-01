#!/usr/bin/env python3
"""Replay registered checks independently and keep input freshness separate from results."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from evidence_freshness import REGISTRY, ROOT, assess, git, revision


HISTORY = 'q042-shared-host-performance-history'
DEPLOYMENT = 'q042-target-host-qualification'
UDP_TURN = 'q042-udp-turn-diagnostic'
PERFORMANCE = 'tools/perf/verify_performance_campaign.py'
UDP_TURN_CHECKER = 'tools/perf/test_q042_turn.py'
S03_DESTINATION = 's03-udp-destination-current-release'
S03_DESTINATION_CHECKER = 'qualification/s03_udp_destination_current_release.py'
S03_DESTINATION_RECORD = 'evidence/s03/udp-destination-daemon-current.json'
S05_NATIVE_ROUTE = 's05-native-route-pairs'
S05_NATIVE_ROUTE_CHECKER = 'tools/reference/verify_native_route_pairs.py'
Q046_NATIVE_SNAPSHOT = 'q046-native-snapshot-source-scope'
Q046_NATIVE_SNAPSHOT_CHECKER = 'tools/decision-coverage/q046_integrated_condition_capture.py'
Q046_NATIVE_SNAPSHOT_RECORD = 'evidence/material-improvements/q046-native-quiescence-integrated.json'
S04_POLICY = 's04-policy-feed'
S04_POLICY_CHECKER = 'tools/reference/verify_current_policy.py'
NATIVE_ADMISSION = 'native-admission'
NATIVE_ADMISSION_CHECKER = 'tools/reference/verify_admission_cache_refresh.py'
CACHE_STATE = 'cache-state'
CACHE_STATE_CHECKER = 'tools/reference/verify_cache_state_refresh.py'
INTEGRATED_FORWARDER = 'integrated-forwarder'
RUNTIME_SOURCE_STALE = 'runtime source differs from current committed source'
SNAPSHOT_ARTIFACT_ROOTS = frozenset({'.reference', 'target'})
# These command-line entry points perform additional work beyond verify().
COMMANDS = {
    INTEGRATED_FORWARDER: 'tools/reference/verify_integrated_forwarder.py',
    's05-followups': 'tools/reference/verify_s05_followups.py',
    's03-udp-wire-limits': 'tools/reference/verify_udp_fuzz_run.py',
    's05-adaptive-health-regressions': 'tools/reference/verify_adaptive_health_regressions.py',
    HISTORY: PERFORMANCE,
    DEPLOYMENT: PERFORMANCE,
    UDP_TURN: UDP_TURN_CHECKER,
    S03_DESTINATION: S03_DESTINATION_CHECKER,
    S05_NATIVE_ROUTE: S05_NATIVE_ROUTE_CHECKER,
    Q046_NATIVE_SNAPSHOT: Q046_NATIVE_SNAPSHOT_CHECKER,
    S04_POLICY: S04_POLICY_CHECKER,
    NATIVE_ADMISSION: NATIVE_ADMISSION_CHECKER,
    CACHE_STATE: CACHE_STATE_CHECKER,
}


def command(row):
    """Use each checker's strict default, including archive pins and current source checks."""
    name, path = row['id'], row['checker']
    if name in COMMANDS:
        if path != COMMANDS[name]:
            raise ValueError(f'{name} has an unexpected checker')
        args = [sys.executable, '-B', path]
        if name == S03_DESTINATION:
            args.extend(['--replay', S03_DESTINATION_RECORD])
        if name == Q046_NATIVE_SNAPSHOT:
            args.append('--replay')
        if name in (NATIVE_ADMISSION, CACHE_STATE):
            args.append('--replay')
        return args
    if not re.fullmatch(r'tools/reference/[a-z][a-z0-9_]*\.py', path):
        raise ValueError(f'invalid checker path for {name}')
    # Some CLIs allow a single unpinned report. The integrated verifier calls
    # their zero-argument verify() instead. Use a fresh interpreter per check.
    return [sys.executable, '-B', '-c',
            "import importlib, sys; sys.path.insert(0, 'tools/reference'); "
            "print(importlib.import_module(sys.argv[1]).verify())", Path(path).stem]


def replay(rows, run=subprocess.run, *, root=ROOT, jobs=1):
    """Run isolated processes and report in registry order, including after rejections."""
    if jobs not in range(1, 5):
        raise ValueError('jobs must be between 1 and 4')
    commands = [(row, command(row)) for row in rows]
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        pending = []
        performance = None
        for row, args in commands:
            shared = row['id'] in (HISTORY, DEPLOYMENT)
            if shared and performance is not None:
                pending.append((row, performance))
                continue
            if jobs > 1 and row['id'] == 's05-followups':
                args.extend(['--jobs', '1'])
            future = pool.submit(run, args, cwd=root, capture_output=True, text=True)
            pending.append((row, future))
            if shared:
                performance = future
        return summarize(pending)


def summarize(pending):
    results = []
    for row, future in pending:
        name = row['id']
        result = future.result()
        status = 'failed' if result.returncode else 'passed'
        # S05 reserves exit 3 for stale captures with passing archive checks.
        if name in ('s05-followups', INTEGRATED_FORWARDER, S05_NATIVE_ROUTE, S04_POLICY,
                    NATIVE_ADMISSION, CACHE_STATE) \
                and result.returncode == 3:
            status = 'requalification_required'
        # Other checkers use the shared runtime-source validator, which raises
        # on stale evidence. Preserve ordinary failures while classifying only
        # that exact source-drift diagnostic as requalification work.
        if status == 'failed' and RUNTIME_SOURCE_STALE in (result.stdout + result.stderr):
            status = 'requalification_required'
        if status == 'passed' and name == DEPLOYMENT:
            plan = json.loads(result.stdout)
            if plan['target_host_campaign'] != 'qualified' or plan['target_qualification_credit'] != 1:
                status = 'unqualified'
        if row['missing_inputs']:
            status = 'missing_inputs'
        results.append(dict(id=name, inputs=row['status'], result=status))
        print(f'{name} {status}', file=sys.stderr, flush=True)
        if status != 'passed':
            print(result.stdout, result.stderr, file=sys.stderr)
    return results


def clean_revision(root=ROOT):
    if (git(root, 'status', '--porcelain', '--untracked-files=all')
            or git(root, 'ls-files', '--others', '--ignored', '--exclude-standard', '--', '.cargo')):
        raise ValueError('replay requires a clean checkout, including Cargo configuration')
    return revision(root, 'HEAD')


def replay_artifact_paths(record):
    """Return the non-Git files whose digests the S03 release replay checks."""
    if not isinstance(record, dict) or not isinstance(record.get('observations'), list):
        raise ValueError('S03 release record has no observation artifact inventory')
    values = [record.get('build_log'), record.get('binary')]
    for observation in record['observations']:
        if not isinstance(observation, dict):
            raise ValueError('S03 release observation is malformed')
        values.extend(observation.get(name) for name in ('profile', 'stdout', 'stderr'))

    paths = []
    seen = set()
    for value in values:
        if not isinstance(value, str):
            raise ValueError('S03 release artifact path is missing')
        path = Path(value)
        if path.is_absolute() or not path.parts or '..' in path.parts:
            raise ValueError(f'S03 release artifact path is unsafe: {value}')
        if path.parts[0] not in SNAPSHOT_ARTIFACT_ROOTS:
            raise ValueError(f'S03 release artifact is outside local artifact roots: {value}')
        if value not in seen:
            seen.add(value)
            paths.append(path)
    return tuple(paths)


def materialize_replay_artifacts(source_root, snapshot_root, record):
    """Copy only the hashed S03 replay artifacts listed by its committed record."""
    source_base = source_root.resolve()
    snapshot_base = snapshot_root.resolve()
    for relative in replay_artifact_paths(record):
        source = source_root / relative
        destination = snapshot_root / relative
        if (source.is_symlink() or not source.is_file()
                or not source.resolve().is_relative_to(source_base)):
            raise ValueError(f'S03 release replay artifact is missing or unsafe: {relative}')
        if (destination.exists() or destination.is_symlink()
                or not destination.resolve(strict=False).is_relative_to(snapshot_base)):
            raise ValueError(f'S03 release replay destination is occupied or unsafe: {relative}')
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)


def q046_integrated_replay_artifacts(record):
    """Return the binary and raw profiles bound by the current Q046 record."""
    if not isinstance(record, dict):
        raise ValueError('Q046 integrated record is malformed')
    environment = record.get('compiler_environment')
    if not isinstance(environment, dict):
        raise ValueError('Q046 integrated compiler environment is missing')
    profile_directory = record.get('profile_directory')
    target_directory = environment.get('CARGO_TARGET_DIR')
    if not isinstance(profile_directory, str) or not isinstance(target_directory, str):
        raise ValueError('Q046 integrated artifact directories are missing')

    def artifact_path(value):
        path = Path(value)
        if (path.is_absolute() or not path.parts or '..' in path.parts
                or path.parts[0] != '.reference'):
            raise ValueError(f'Q046 integrated artifact path is unsafe: {value}')
        return path

    binary = artifact_path(str(Path(target_directory) / 'release/tdnsd'))
    binary_digest = record.get('binary_sha256')
    if not isinstance(binary_digest, str) or re.fullmatch(r'[0-9a-f]{64}', binary_digest) is None:
        raise ValueError('Q046 integrated binary digest is malformed')
    cases = record.get('cases')
    expected_cases = {'zero', 'udp_owner', 'tcp_stream', 'tcp_connecting', 'shutdown_tcp_connecting'}
    if not isinstance(cases, dict) or set(cases) != expected_cases:
        raise ValueError('Q046 integrated case artifact inventory differs')
    artifacts = [(binary, binary_digest)]
    for name in sorted(cases):
        row = cases[name]
        if not isinstance(row, dict) or not isinstance(row.get('profile'), str):
            raise ValueError(f'{name}: Q046 integrated profile path is missing')
        profile_name = row['profile']
        if Path(profile_name).name != profile_name:
            raise ValueError(f'{name}: Q046 integrated profile path is unsafe')
        profile = artifact_path(str(Path(profile_directory) / profile_name))
        digest = row.get('profile_sha256')
        if not isinstance(digest, str) or re.fullmatch(r'[0-9a-f]{64}', digest) is None:
            raise ValueError(f'{name}: Q046 integrated profile digest is malformed')
        artifacts.append((profile, digest))
    if len({path for path, _ in artifacts}) != len(artifacts):
        raise ValueError('Q046 integrated artifact paths are duplicated')
    return tuple(artifacts)


def materialize_q046_integrated_artifacts(source_root, snapshot_root, record):
    """Copy only the digest-bound binary and raw profiles into a replay snapshot."""
    source_base = source_root.resolve()
    snapshot_base = snapshot_root.resolve()
    for relative, expected_digest in q046_integrated_replay_artifacts(record):
        source = source_root / relative
        destination = snapshot_root / relative
        if (source.is_symlink() or not source.is_file()
                or not source.resolve().is_relative_to(source_base)):
            raise ValueError(f'Q046 integrated replay artifact is missing or unsafe: {relative}')
        with source.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if digest != expected_digest:
            raise ValueError(f'Q046 integrated replay artifact digest differs: {relative}')
        if (destination.exists() or destination.is_symlink()
                or not destination.resolve(strict=False).is_relative_to(snapshot_base)):
            raise ValueError(f'Q046 integrated replay destination is occupied or unsafe: {relative}')
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        with destination.open('rb') as stream:
            copied_digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if copied_digest != expected_digest:
            raise ValueError(f'Q046 integrated replay copy digest differs: {relative}')


@contextmanager
def snapshot(root, candidate, selected_ids=None):
    """Replay against a detached commit with only its recorded local artifacts."""
    with tempfile.TemporaryDirectory(prefix='tdns-replay-') as directory:
        tree = Path(directory) / 'source'
        git(root, 'worktree', 'add', '--quiet', '--detach', str(tree), candidate)
        try:
            # Archive checks require files omitted by the caller's sparse selection.
            git(tree, 'sparse-checkout', 'disable')
            if clean_revision(tree) != candidate:
                raise ValueError('snapshot differs from requested candidate')
            if selected_ids is None or S03_DESTINATION in selected_ids:
                record_path = tree / S03_DESTINATION_RECORD
                if record_path.is_file():
                    record = json.loads(record_path.read_bytes())
                    materialize_replay_artifacts(root, tree, record)
            if selected_ids is None or Q046_NATIVE_SNAPSHOT in selected_ids:
                record_path = tree / Q046_NATIVE_SNAPSHOT_RECORD
                if record_path.is_file():
                    record = json.loads(record_path.read_bytes())
                    materialize_q046_integrated_artifacts(root, tree, record)
            yield tree
        finally:
            # Only this invocation's temporary checkout is disposable.
            git(root, 'worktree', 'remove', '--force', str(tree))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--only', action='append', metavar='ID', help='repeat to select individual campaigns')
    parser.add_argument('--jobs', type=int, choices=range(1, 5), default=1,
                        help='maximum simultaneous campaign processes (default: 1)')
    parser.add_argument('--snapshot', action='store_true',
                        help='use a clean detached worktree and materialize recorded local artifacts')
    args = parser.parse_args()
    try:
        candidate = clean_revision()
        with snapshot(ROOT, candidate, None if args.only is None else set(args.only)) \
                if args.snapshot else nullcontext(ROOT) as root:
            registry = json.loads((root / REGISTRY.relative_to(ROOT)).read_bytes())
            rows = assess(root, registry, candidate, working_tree=False)['campaigns']
            selected = set(args.only or [row['id'] for row in rows])
            if not selected or selected - {row['id'] for row in rows}:
                raise ValueError('empty selection or unknown campaign ID')
            results = replay([row for row in rows if row['id'] in selected], root=root, jobs=args.jobs)
            if clean_revision(root) != candidate:
                raise ValueError('candidate changed during replay')
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(2, f'Cannot replay campaigns: {error}\n')
    print(json.dumps(dict(schema=1, candidate=candidate, campaigns=results), indent=2))
    return int(any(row['result'] != 'passed' for row in results))


if __name__ == '__main__':
    sys.exit(main())
