"""Freeze a stock daemon after rebuilding every repository path dependency."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

from compare_policy_lists import require
from runtime_source import capture_runtime_source, validate_runtime_source

ROOT = Path(__file__).resolve().parents[2]
SELF = 'tools/reference/native_stock_build.py'
CARGO_ARGS = ['build', '-p', 'tdnsd', '--locked', '--offline', '--features',
              'tdns-resolver/fixture-roots', '--message-format=json']
BUILD_ENV = dict(CARGO_PROFILE_DEV_DEBUG='0', CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='4')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_checkout(root, checkout, commit):
    """Materialize Cargo inputs without first checking out the evidence archive."""
    subprocess.run(['git', 'worktree', 'add', '--detach', '--no-checkout', str(checkout), commit],
                   cwd=root, check=True, stdout=subprocess.DEVNULL)
    subprocess.run(['git', 'sparse-checkout', 'set', '--cone', 'crates', 'vendor', '.cargo'],
                   cwd=checkout, check=True)
    subprocess.run(['git', 'checkout', '--detach', commit], cwd=checkout, check=True,
                   stdout=subprocess.DEVNULL)


def project_artifacts(messages, root=ROOT):
    records = []
    for row in messages:
        if row.get('reason') != 'compiler-artifact':
            continue
        manifest = Path(row['manifest_path']).resolve()
        if not manifest.is_relative_to(root):
            continue
        require(row['fresh'] is False, 'stock build reused a repository artifact')
        records.append(dict(manifest=manifest.relative_to(root).as_posix(),
                            target=row['target']['name'], fresh=False))
    require(any(row['manifest'] == 'crates/tdns-resolver/Cargo.toml' for row in records) and
            any(row['manifest'] == 'crates/tdnsd/Cargo.toml' for row in records),
            'stock build omitted resolver or daemon compilation')
    return sorted(records, key=lambda row: (row['manifest'], row['target']))


def validate(record, *, require_current=True):
    require(record['schema'] == 1 and record['role'] == 'stock' and record['exit_code'] == 0 and
            record['cargo_args'] == CARGO_ARGS and record['environment'] == BUILD_ENV and
            record['rustc'].startswith('rustc 1.99.1 ') and
            record['features'] == ['tdns-resolver/fixture-roots'] and
            record['profile'] == 'dev' and record['isolated_target'] is True,
            'stock daemon build configuration differs')
    commit = record['source_commit']
    require(type(record.get('recipe_source_sha256')) is dict and
            set(record['recipe_source_sha256']) == {SELF},
            'stock daemon recipe evidence missing; rebuild with native_stock_build.py')
    expected = hashlib.sha256(subprocess.check_output(['git', 'show', f'{commit}:{SELF}'], cwd=ROOT)).hexdigest()
    require(record.get('recipe_source_sha256') == {SELF: expected}, 'stock daemon recipe source differs')
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    require(record['cargo_lock_sha256'] == hashlib.sha256(subprocess.check_output(
        ['git', 'show', f'{commit}:Cargo.lock'], cwd=ROOT)).hexdigest(), 'stock daemon lockfile differs')
    artifacts = record['project_artifacts']
    require(type(artifacts) is list and artifacts and all(type(row) is dict and
            set(row) == {'manifest', 'target', 'fresh'} and row['fresh'] is False for row in artifacts) and
            any(row['manifest'] == 'crates/tdns-resolver/Cargo.toml' for row in artifacts) and
            any(row['manifest'] == 'crates/tdnsd/Cargo.toml' for row in artifacts),
            'stock daemon repository rebuild evidence missing')


def audit(work, record=None):
    actual = json.loads((work / 'build-record.json').read_bytes())
    require(record is None or actual == record, 'stock daemon build record substituted')
    validate(actual)
    for name, field in (('tdnsd', 'binary_sha256'), ('build.log', 'build_log_sha256'),
                        ('clean.log', 'clean_log_sha256'), ('artifacts.jsonl', 'artifact_sha256'),
                        ('source.path', 'source_root_sha256')):
        require(sha(work / name) == actual[field], 'stock daemon retained artifact changed: ' + name)
    root = Path((work / 'source.path').read_text().strip())
    messages = [json.loads(line) for line in (work / 'artifacts.jsonl').read_text().splitlines()]
    require(project_artifacts(messages, root) == actual['project_artifacts'],
            'stock daemon compiler artifacts differ from recorded rebuild')
    return actual


def build(work, target):
    require(not work.exists(), 'do not overwrite a frozen stock build')
    require(target != ROOT / 'target' and target != ROOT, 'use a separate reference target directory')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    recipe = hashlib.sha256(subprocess.check_output(['git', 'show', f'{commit}:{SELF}'], cwd=ROOT)).hexdigest()
    require(sha(ROOT / SELF) == recipe, 'stock build recipe is uncommitted')
    runtime = capture_runtime_source(ROOT, commit)
    environment = os.environ | BUILD_ENV | dict(CARGO_TARGET_DIR=str(target))
    metadata = json.loads(subprocess.check_output(['cargo', '+1.99.1', 'metadata', '--locked', '--offline',
                          '--format-version=1'], cwd=ROOT, env=environment))
    packages = sorted({f'{row["name"]}@{row["version"]}' for row in metadata['packages']
                       if row['source'] is None and Path(row['manifest_path']).resolve().is_relative_to(ROOT)})
    require(packages, 'stock build has no repository packages')
    work.mkdir(parents=True)
    (work / 'source.path').write_text(str(ROOT) + '\n')
    with (work / 'clean.log').open('w') as log:
        subprocess.run(['cargo', '+1.99.1', 'clean', *[arg for package in packages for arg in ('-p', package)]],
                       cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT, check=True)
    with (work / 'build.log').open('w') as log, (work / 'artifacts.jsonl').open('w') as stream:
        subprocess.run(['cargo', '+1.99.1', *CARGO_ARGS], cwd=ROOT, env=environment,
                       stdout=stream, stderr=log, check=True)
    messages = [json.loads(line) for line in (work / 'artifacts.jsonl').read_text().splitlines()]
    artifacts = project_artifacts(messages)
    binaries = [Path(row['executable']) for row in messages if row.get('reason') == 'compiler-artifact' and
                row['target']['name'] == 'tdnsd' and row.get('executable') is not None]
    require(len(binaries) == 1, 'stock daemon executable is ambiguous')
    shutil.copy2(binaries[0], work / 'tdnsd')
    record = dict(schema=1, role='stock', source_commit=commit, runtime_source=runtime,
                  recipe_source_sha256={SELF: recipe}, cleaned_packages=packages, project_artifacts=artifacts,
                  clean_log_sha256=sha(work / 'clean.log'), source_root_sha256=sha(work / 'source.path'),
                  binary_sha256=sha(work / 'tdnsd'),
                  cargo_lock_sha256=sha(ROOT / 'Cargo.lock'),
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '--version'], text=True).strip(),
                  cargo=subprocess.check_output(['cargo', '+1.99.1', '--version'], text=True).strip(),
                  features=['tdns-resolver/fixture-roots'], profile='dev', environment=BUILD_ENV,
                  cargo_args=CARGO_ARGS, isolated_target=True, exit_code=0,
                  build_log_sha256=sha(work / 'build.log'), artifact_sha256=sha(work / 'artifacts.jsonl'))
    validate(record)
    (work / 'build-record.json').write_text(json.dumps(record, indent=2) + '\n')
    audit(work, record)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--target', type=Path, required=True)
    args = parser.parse_args()
    build(args.work.resolve(), args.target.resolve())
    print('Stock daemon rebuilt, source-bound and frozen.')
