#!/usr/bin/env python3
"""Compare the committed ECS scope scanner with the committed hybrid index."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import ecs_prefix_profile as trial
from ecs_overlap_distribution import distribution
from record_ecs_lookup_profile import ROOT, git_text, host_facts, sha256


FOLDER = ROOT / 'evidence/s05/ecs-hybrid-trial'
SCRIPT = 'tools/perf/ecs_scope_index_profile.py'
OVERLAP_ARCHIVE = 'evidence/s05/overlap-views/rust-0ffdc971.json.gz'
INPUTS = tuple(dict.fromkeys((
    *trial.RUNTIME_SOURCE,
    'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml',
    'crates/tdns-cache/Cargo.toml',
    'tools/perf/ecs_prefix_trial.rs', 'tools/perf/ecs_prefix_profile.py',
    'tools/perf/ecs_overlap_distribution.py', 'tools/perf/record_ecs_lookup_profile.py',
    'tools/perf/test_ecs_scope_index_profile.py', OVERLAP_ARCHIVE, SCRIPT,
)))
ORDER = trial.ORDER
CARGO = trial.CARGO
SHARED_INPUTS = tuple(path for path in INPUTS if path not in {
    'crates/tdns-cache/src/lib.rs', 'tools/perf/test_ecs_scope_index_profile.py', SCRIPT,
})


def tree_file(revision: str, path: str) -> bytes:
    return subprocess.check_output(
        ['git', 'show', f'{revision}:{path}'], cwd=ROOT,
    )


def current_inputs() -> dict[str, str]:
    return {path: sha256((ROOT / path).read_bytes()) for path in INPUTS}


def tracked_inputs(revision: str, paths: tuple[str, ...] = INPUTS) -> dict[str, str]:
    return {path: sha256(tree_file(revision, path)) for path in paths}


def check_clean_inputs() -> None:
    dirty = git_text('status', '--porcelain', '--untracked-files=all', '--', *INPUTS)
    if dirty:
        raise ValueError(f'profile inputs are not committed:\n{dirty}')


def source_for(revision: str) -> bytes:
    library, _support = trial.RUNTIME_SOURCE
    source = tree_file(revision, library)
    source += trial.MEASURE_VECTOR.encode()
    return source


def execute(command: list[str], name: str, folder: Path, work: Path, env: dict) -> None:
    with (folder / f'{name}.stdout').open('wb') as stdout, \
            (folder / f'{name}.stderr').open('wb') as stderr:
        subprocess.run(
            command, cwd=work, env=env, stdout=stdout, stderr=stderr,
            check=True, timeout=180,
        )


def record(folder: Path, baseline: str) -> dict:
    check_clean_inputs()
    candidate = git_text('rev-parse', 'HEAD')
    baseline = git_text('rev-parse', '--verify', f'{baseline}^{{commit}}')
    subprocess.run(
        ['git', 'merge-base', '--is-ancestor', baseline, candidate],
        cwd=ROOT, check=True,
    )
    runtime_changes = git_text(
        'diff', '--name-only', baseline, candidate, '--',
        'crates/tdns-cache/src', 'crates/tdns-cache/Cargo.toml',
    ).splitlines()
    if runtime_changes != [trial.RUNTIME_SOURCE[0]]:
        raise ValueError(f'paired revisions differ outside the scope-index library: {runtime_changes}')
    initial = current_inputs()
    if initial != tracked_inputs(candidate):
        raise ValueError('candidate source tree differs from the committed inputs')
    baseline_inputs = tracked_inputs(baseline, SHARED_INPUTS)
    if any(baseline_inputs[path] != initial[path] for path in SHARED_INPUTS):
        raise ValueError('baseline and candidate differ in workload, dependencies or support code')
    if not folder.is_relative_to(ROOT) or folder.exists():
        raise ValueError('capture path must be a fresh directory inside the repository')
    folder.mkdir(parents=True, exist_ok=False)

    report = {
        'schema': 1,
        'case': 'S05-ECS-001',
        'source': {
            'baseline_commit': baseline,
            'candidate_commit': candidate,
            'baseline_sha256': {
                path: sha256(tree_file(baseline, path)) for path in trial.RUNTIME_SOURCE
            },
            'candidate_sha256': {
                path: initial[path] for path in trial.RUNTIME_SOURCE
            },
        },
        'inputs': initial,
        'host': host_facts(),
        'observed_overlap': distribution(ROOT),
        'start_utc': datetime.now(timezone.utc).isoformat(),
        'rustc': subprocess.check_output(
            ['rustc', '+1.99.1', '-Vv'], cwd=ROOT, text=True,
        ).strip(),
        'order': ORDER,
        'builds': {},
        'runs': [],
    }

    env = os.environ.copy()
    for name in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC_WRAPPER',
                 'RUSTC_WORKSPACE_WRAPPER'):
        env.pop(name, None)
    with tempfile.TemporaryDirectory(prefix='ecs-scope-index-', dir=folder) as temp:
        work = Path(temp)
        env['CARGO_TARGET_DIR'] = str(work / 'deps')
        execute(CARGO, 'cargo', folder, ROOT, env)
        dependency, = (work / 'deps/release/deps').glob('libipnet-*.rlib')
        report['ipnet'] = str(dependency.relative_to(work))
        shutil.copyfile(ROOT / 'tools/perf/ecs_prefix_trial.rs', work / 'ecs_prefix_trial.rs')

        for role, revision in (('scan', baseline), ('index', candidate)):
            build = work / role
            build.mkdir()
            (build / 'lib.rs').write_bytes(source_for(revision))
            (build / 'ecs_cache.rs').write_bytes(tree_file(revision, trial.RUNTIME_SOURCE[1]))
            commands = trial.build_commands(role, report['ipnet'])
            for step, command in enumerate(commands):
                execute(command, f'{role}-build-{step}', folder, work, env)
            binary = build / 'trial'
            report['builds'][role] = {
                'source_commit': revision,
                'instrumented_library_sha256': sha256((build / 'lib.rs').read_bytes()),
                'binary_sha256': sha256(binary.read_bytes()),
                'commands': commands,
            }

        for index, role in enumerate(ORDER):
            name = f'{index}-{role}'
            run = {
                'role': role,
                'load_average': os.getloadavg(),
                'binary_sha256': report['builds'][role]['binary_sha256'],
            }
            execute([f'{role}/trial'], name, folder, work, env)
            run.update(exit_code=0, measurements=trial.summarize(folder / f'{name}.stdout'))
            report['runs'].append(run)

    if current_inputs() != initial or git_text('rev-parse', 'HEAD') != candidate:
        raise ValueError('profile inputs changed during capture')
    report['artifacts'] = trial.artifacts(folder)
    report['cargo'] = CARGO
    report['ratios'] = trial.ratios(report['runs'])
    (folder / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def verify(folder: Path) -> dict:
    report = json.loads((folder / 'report.json').read_bytes())
    source = report['source']
    baseline = source['baseline_commit']
    candidate = source['candidate_commit']
    if (report['schema'] != 1 or report['case'] != 'S05-ECS-001'
            or report['inputs'] != current_inputs()
            or report['inputs'] != tracked_inputs(candidate)
            or report['observed_overlap'] != distribution(ROOT)
            or report['artifacts'] != trial.artifacts(folder)
            or report['order'] != list(ORDER) or report['cargo'] != CARGO
            or not report['rustc'].startswith('rustc 1.99.1 ')):
        raise ValueError('profile report, inputs, order or logs differ')
    subprocess.run(
        ['git', 'merge-base', '--is-ancestor', baseline, candidate],
        cwd=ROOT, check=True,
    )
    subprocess.run(
        ['git', 'merge-base', '--is-ancestor', candidate, git_text('rev-parse', 'HEAD')],
        cwd=ROOT, check=True,
    )
    runtime_changes = git_text(
        'diff', '--name-only', baseline, candidate, '--',
        'crates/tdns-cache/src', 'crates/tdns-cache/Cargo.toml',
    ).splitlines()
    if runtime_changes != [trial.RUNTIME_SOURCE[0]]:
        raise ValueError(f'paired revisions differ outside the scope-index library: {runtime_changes}')
    baseline_inputs = tracked_inputs(baseline, SHARED_INPUTS)
    if any(baseline_inputs[path] != report['inputs'][path] for path in SHARED_INPUTS):
        raise ValueError('baseline and candidate differ in workload, dependencies or support code')
    for path in trial.RUNTIME_SOURCE:
        if source['baseline_sha256'][path] != sha256(tree_file(baseline, path)):
            raise ValueError(f'baseline source differs: {path}')
        if source['candidate_sha256'][path] != sha256(tree_file(candidate, path)):
            raise ValueError(f'candidate source differs: {path}')
    if source['baseline_sha256'][trial.RUNTIME_SOURCE[1]] != \
            source['candidate_sha256'][trial.RUNTIME_SOURCE[1]]:
        raise ValueError('ECS selection support changed between paired builds')
    for role, revision in (('scan', baseline), ('index', candidate)):
        build = report['builds'][role]
        expected_source = source_for(revision)
        if (build['source_commit'] != revision
                or build['instrumented_library_sha256'] != sha256(expected_source)
                or build['commands'] != trial.build_commands(role, report['ipnet'])):
            raise ValueError(f'{role} source or command differs')
        if build['binary_sha256'] == report['builds']['scan' if role == 'index' else 'index']['binary_sha256']:
            raise ValueError('scanner and index binaries must differ')
    for index, (role, run) in enumerate(zip(ORDER, report['runs'], strict=True)):
        if (run['role'] != role or run['exit_code'] != 0
                or run['binary_sha256'] != report['builds'][role]['binary_sha256']
                or run['measurements'] != trial.summarize(folder / f'{index}-{role}.stdout')):
            raise ValueError(f'invalid process or reconstructed summary: {index}-{role}')
    if report['ratios'] != trial.ratios(report['runs']):
        raise ValueError('paired ratios differ')
    return {
        'case': report['case'],
        'baseline': baseline,
        'candidate': candidate,
        'order': ORDER,
        'workloads_per_process': len(report['ratios']),
        'samples_per_workload': trial.SAMPLES,
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record', action='store_true', help='capture into a new directory')
    parser.add_argument('--baseline', help='scanner commit; defaults to HEAD^')
    parser.add_argument('--folder', type=Path, default=FOLDER)
    args = parser.parse_args()
    folder = args.folder.resolve()
    if args.record:
        baseline = args.baseline or git_text('rev-parse', 'HEAD^')
        record(folder, baseline)
    print(json.dumps(verify(folder), indent=2))
