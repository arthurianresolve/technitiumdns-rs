#!/usr/bin/env python3
"""Record or replay the isolated MI-028 sorted-prefix experiment."""

import argparse
import csv
from datetime import datetime, timezone
from itertools import product
import json
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess
import tempfile

from ecs_overlap_distribution import distribution
from record_ecs_lookup_profile import ROOT, RUNTIME_SOURCE, git_text, host_facts, sha256


FOLDER = ROOT / 'evidence/s05/ecs-prefix-trial'
INPUTS = (
    *RUNTIME_SOURCE, 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml',
    'crates/tdns-cache/Cargo.toml', 'tools/perf/ecs_prefix_table.rs',
    'tools/perf/ecs_prefix_trial.rs', 'tools/perf/ecs_prefix_profile.py',
    'tools/perf/ecs_overlap_distribution.py', 'tools/perf/record_ecs_lookup_profile.py',
)
ORDER = ('scan', 'index', 'index', 'scan')
FAMILIES = (4, 6)
SCOPES = (1, 2, 4, 16, 64)
SAMPLES = 7
METRICS = ('lookup_ns', 'admit_ns', 'replace_ns', 'expire_ns')
HEADER = ['family', 'scopes', 'sample', 'lookups', 'writes', *METRICS, 'vector_bytes']
CARGO = ['cargo', '+1.99.1', 'build', '-p', 'tdns-cache', '--release', '--locked', '--offline', '--quiet']
RUSTC = ['rustc', '+1.99.1', '--edition=2024', '-O', '-Dwarnings', '-Funsafe-code',
         '-L', 'dependency=deps/release/deps']
MEASURE_VECTOR = """
impl<Q, V> ScopedCache<Q, V> {
    /// Reserved heap space for the per-key scope vectors only.
    pub fn scope_vector_bytes(&self) -> usize {
        self.entries.values().map(|entries| {
            entries.capacity() * std::mem::size_of::<ScopedEntry<CacheValue<V>>>()
        }).sum()
    }
}
"""


def inputs() -> dict:
    return {path: sha256((ROOT / path).read_bytes()) for path in INPUTS}


def library(role: str) -> str:
    """Apply the three changes only to the trial copy of the library."""
    source = (ROOT / RUNTIME_SOURCE[0]).read_text() + MEASURE_VECTOR
    if role == 'scan':
        return source
    changes = (
        ('    select_scope, select_scope_by,\n};',
         '};\nmod ecs_prefix_table;\nuse ecs_prefix_table::{insert_scope, select_scope, select_scope_by};'),
        ('entries.swap_remove(index)', 'entries.remove(index)'),
        ('''self.entries
            .entry(Arc::clone(&key))
            .or_default()
            .push(new_entry);''',
         'insert_scope(self.entries.entry(Arc::clone(&key)).or_default(), new_entry);'),
    )
    for before, after in changes:
        if source.count(before) != 1:
            raise ValueError(f'index overlay has lost its unique anchor: {before}')
        source = source.replace(before, after)
    return source


def build_commands(role: str, dependency: str) -> list:
    return [
        [*RUSTC, '--crate-name=tdns_cache', '--crate-type=rlib', f'{role}/lib.rs',
         '--extern', f'ipnet={dependency}', '-o', f'{role}/libtdns_cache.rlib'],
        [*RUSTC, 'ecs_prefix_trial.rs', '--extern', f'tdns_cache={role}/libtdns_cache.rlib',
         '-o', f'{role}/trial'],
    ]


def record(folder: Path) -> None:
    base = git_text('rev-parse', 'HEAD')
    dirty = git_text('status', '--porcelain', '--untracked-files=all', '--', *INPUTS)
    if dirty:
        raise ValueError(f'commit trial inputs before capture:\n{dirty}')
    initial = inputs()
    folder.mkdir(parents=True, exist_ok=False)
    report = {
        'schema': 1, 'source_commit': base, 'inputs': initial,
        'host': host_facts(), 'observed_overlap': distribution(ROOT),
        'start_utc': datetime.now(timezone.utc).isoformat(),
        'rustc': subprocess.check_output(['rustc', '+1.99.1', '-Vv'], text=True).strip(),
        'order': ORDER, 'builds': {}, 'runs': [],
    }
    # Keep failing logs in the newly allocated capture directory. Only a
    # complete capture with a stable source tree receives a report.
    env = os.environ.copy()
    for name in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER'):
        env.pop(name, None)
    with tempfile.TemporaryDirectory(prefix='mi028-', dir=folder) as temp:
        work = Path(temp)
        env['CARGO_TARGET_DIR'] = str(work / 'deps')

        def execute(command, name, cwd=work):
            with (folder / f'{name}.stdout').open('wb') as stdout, (folder / f'{name}.stderr').open('wb') as stderr:
                subprocess.run(command, cwd=cwd, env=env, stdout=stdout, stderr=stderr,
                               check=True, timeout=180)

        execute(CARGO, 'cargo', ROOT)
        dependency, = (work / 'deps/release/deps').glob('libipnet-*.rlib')
        report['ipnet'] = str(dependency.relative_to(work))
        shutil.copyfile(ROOT / 'tools/perf/ecs_prefix_trial.rs', work / 'ecs_prefix_trial.rs')
        for role in ('scan', 'index'):
            build = work / role
            build.mkdir()
            (build / 'lib.rs').write_text(library(role))
            shutil.copyfile(ROOT / RUNTIME_SOURCE[1], build / 'ecs_cache.rs')
            if role == 'index':
                shutil.copyfile(ROOT / 'tools/perf/ecs_prefix_table.rs', build / 'ecs_prefix_table.rs')
            for step, command in enumerate(build_commands(role, report['ipnet'])):
                execute(command, f'{role}-build-{step}')
            report['builds'][role] = {
                'overlay_sha256': sha256((build / 'lib.rs').read_bytes()),
                'binary_sha256': sha256((build / 'trial').read_bytes()),
                'commands': build_commands(role, report['ipnet']),
            }
        for i, role in enumerate(ORDER):
            name = f'{i}-{role}'
            run = {'role': role, 'load_average': os.getloadavg(),
                   'binary_sha256': sha256((work / role / 'trial').read_bytes())}
            execute([f'{role}/trial'], name)
            run.update(exit_code=0, measurements=summarize(folder / f'{name}.stdout'))
            report['runs'].append(run)
    if inputs() != initial or base != git_text('rev-parse', 'HEAD'):
        raise ValueError('MI-028 inputs changed during capture')
    report['artifacts'] = artifacts(folder)
    report['cargo'] = CARGO
    report['ratios'] = ratios(report['runs'])
    (folder / 'report.json').write_text(json.dumps(report, indent=2) + '\n')


def artifacts(folder: Path) -> dict:
    """Require the output and diagnostic log of every build and process."""
    names = ['cargo', *(f'{role}-build-{step}' for role in ('scan', 'index') for step in (0, 1))]
    runs = [f'{i}-{role}' for i, role in enumerate(ORDER)]
    result = {}
    for name in names + runs:
        for suffix in ('stdout', 'stderr'):
            path = folder / f'{name}.{suffix}'
            data = path.read_bytes()
            if bool(data) != (name in runs and suffix == 'stdout'):
                raise ValueError(f'unexpected or missing process output: {path.name}')
            result[path.name] = sha256(data)
    return result


def summarize(path: Path) -> dict:
    """Reconstruct medians from the complete, ordered samples of one process."""
    with path.open(newline='') as stream:
        reader = csv.reader(stream)
        if next(reader, None) != HEADER:
            raise ValueError(f'invalid trial header: {path.name}')
        rows = list(reader)
    groups = {}
    grid = product(FAMILIES, SCOPES, range(SAMPLES))
    for expected, row in zip(grid, rows, strict=True):
        values = list(map(int, row))
        if (len(values) != len(HEADER) or tuple(values[:3]) != expected
                or values[3:5] != [60_000, 2048] or min(values[5:]) <= 0):
            raise ValueError(f'invalid workload or duration: {path.name} {expected}')
        family, scopes, _ = expected
        groups.setdefault(f'ipv{family}/{scopes}', []).append(values)
    result = {}
    for name, samples in groups.items():
        sizes = {row[-1] for row in samples}
        if len(sizes) != 1:
            raise ValueError(f'unstable vector reservation: {path.name} {name}')
        result[name] = {
            metric: round(median(row[i] / row[3 if i == 5 else 4] for row in samples), 3)
            for i, metric in enumerate(METRICS, 5)
        }
        result[name]['vector_bytes'] = sizes.pop()
    return result


def ratios(runs: list) -> dict:
    """Index / scan ratios in each adjacent pair, preserving both orders."""
    output = {}
    for name in runs[0]['measurements']:
        measurements = [run['measurements'][name] for run in runs]
        output[name] = {
            metric: [round(measurements[b][metric] / measurements[a][metric], 4)
                     for a, b in ((0, 1), (3, 2))]
            for metric in (*METRICS, 'vector_bytes')
        }
    return output


def verify(folder: Path) -> dict:
    report = json.loads((folder / 'report.json').read_bytes())
    base = report['source_commit']
    if (report['schema'] != 1 or report['inputs'] != inputs()
            or report['observed_overlap'] != distribution(ROOT)
            or report['artifacts'] != artifacts(folder)
            or report['order'] != list(ORDER) or report['cargo'] != CARGO
            or not report['rustc'].startswith('rustc 1.99.1 ')
            or git_text('rev-parse', '--verify', f'{base}^{{commit}}') != base):
        raise ValueError('MI-028 build, archive, source, order or logs differ')
    for path, digest in report['inputs'].items():
        if sha256(subprocess.check_output(['git', 'show', f'{base}:{path}'], cwd=ROOT)) != digest:
            raise ValueError(f'not captured from the recorded revision: {path}')
    builds = report['builds']
    if builds['scan']['binary_sha256'] == builds['index']['binary_sha256']:
        raise ValueError('expected distinct scanner and index builds')
    for i, (role, run) in enumerate(zip(ORDER, report['runs'], strict=True)):
        build = builds[role]
        if (run['role'] != role or run['exit_code'] != 0
                or run['binary_sha256'] != build['binary_sha256']
                or build['overlay_sha256'] != sha256(library(role).encode())
                or build['commands'] != build_commands(role, report['ipnet'])
                or run['measurements'] != summarize(folder / f'{i}-{role}.stdout')):
            raise ValueError(f'invalid build, process or summary: {i}-{role}')
    if report['ratios'] != ratios(report['runs']):
        raise ValueError('MI-028 paired ratios differ')
    return {'source': base, 'order': ORDER, 'workloads_per_process': len(report['ratios']),
            'samples_per_workload': SAMPLES, 'daemon_overlap': report['observed_overlap']['counts']}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record', action='store_true', help='capture into a new directory')
    parser.add_argument('--folder', type=Path, default=FOLDER)
    args = parser.parse_args()
    target = args.folder.resolve()
    if args.record:
        record(target)
    print(json.dumps(verify(target), indent=2))
