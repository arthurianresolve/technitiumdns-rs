"""Build and audit the DNSCrypt-enabled daemon used by iterative admission controls."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

from compare_policy_lists import require
import native_stock_build as stock
from runtime_source import capture_runtime_source, validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
SELF = 'tools/reference/native_admission_build.py'
CARGO_ARGS = ['build', '-p', 'tdnsd', '--locked', '--offline', '--features',
              'dnscrypt,tdns-resolver/fixture-roots', '--message-format=json']
FEATURES = ['dnscrypt', 'tdns-resolver/fixture-roots']
BUILD_ENV = dict(CARGO_PROFILE_DEV_DEBUG='0', CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='4')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def committed_recipe(commit):
    return hashlib.sha256(subprocess.check_output(['git', 'show', f'{commit}:{SELF}'], cwd=ROOT)).hexdigest()


def validate_shape(record):
    require(type(record) is dict and record.get('schema') == 1 and record.get('role') == 'admission'
            and record.get('exit_code') == 0 and record.get('features') == FEATURES
            and record.get('profile') == 'dev' and record.get('cargo_args') == CARGO_ARGS
            and record.get('environment') == BUILD_ENV and record.get('isolated_target') is True
            and type(record.get('rustc')) is str and record['rustc'].startswith('rustc 1.99.1 '),
            'admission daemon build configuration differs')
    for key in ('binary_sha256', 'build_log_sha256',
                'clean_log_sha256', 'cargo_lock_sha256', 'artifact_sha256', 'source_root_sha256'):
        require(type(record.get(key)) is str and len(record[key]) == 64
                and all(char in '0123456789abcdef' for char in record[key]),
                'admission daemon build digest missing')
    artifacts = record.get('project_artifacts')
    require(type(artifacts) is list and artifacts and all(type(row) is dict and
            set(row) == {'manifest', 'target', 'fresh'} and row['fresh'] is False for row in artifacts)
            and any(row['manifest'] == 'crates/tdns-resolver/Cargo.toml' for row in artifacts)
            and any(row['manifest'] == 'crates/tdnsd/Cargo.toml' and row['target'] == 'tdnsd'
                    for row in artifacts), 'admission daemon repository rebuild evidence missing')


def validate(record, *, require_current=True):
    require(type(require_current) is bool, 'admission build qualification mode must be boolean')
    commit = record.get('source_commit')
    require(type(commit) is str and len(commit) == 40,
            'admission daemon source commit invalid')
    validate_runtime_source(record.get('runtime_source'), ROOT, commit, require_current=require_current)
    validate_shape(record)
    require(record.get('recipe_source_sha256') == {SELF: committed_recipe(commit)},
            'admission daemon build recipe source differs')
    if require_current:
        require(sha(ROOT / SELF) == record['recipe_source_sha256'][SELF],
                'admission daemon build recipe is not the committed current source')
    lock = subprocess.check_output(['git', 'show', f'{commit}:Cargo.lock'], cwd=ROOT)
    require(record['cargo_lock_sha256'] == hashlib.sha256(lock).hexdigest(),
            'admission daemon Cargo lock differs')


def audit(work, record=None):
    actual = json.loads((work / 'build-record.json').read_bytes())
    require(record is None or actual == record, 'admission daemon build record substituted')
    validate(actual)
    for name, field in (('tdnsd', 'binary_sha256'), ('build.log', 'build_log_sha256'),
                        ('clean.log', 'clean_log_sha256'), ('artifacts.jsonl', 'artifact_sha256'),
                        ('source.path', 'source_root_sha256')):
        require(sha(work / name) == actual[field], 'admission daemon retained artifact changed: ' + name)
    root = Path((work / 'source.path').read_text().strip())
    messages = [json.loads(line) for line in (work / 'artifacts.jsonl').read_text().splitlines()]
    require(stock.project_artifacts(messages, root) == actual['project_artifacts'],
            'admission daemon compiler artifacts differ from recorded rebuild')
    return actual


def build(work, target):
    require(not work.exists(), 'do not overwrite a frozen admission daemon build')
    require(target != ROOT and target != ROOT / 'target', 'use a separate admission build target')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    recipe = committed_recipe(commit)
    require(sha(ROOT / SELF) == recipe, 'commit the admission build recipe before measuring')
    runtime = capture_runtime_source(ROOT, commit)
    environment = os.environ | BUILD_ENV | dict(CARGO_TARGET_DIR=str(target))
    metadata = json.loads(subprocess.check_output(['cargo', '+1.99.1', 'metadata', '--locked', '--offline',
                              '--format-version=1'], cwd=ROOT, env=environment))
    packages = sorted({f'{row["name"]}@{row["version"]}' for row in metadata['packages']
                       if row['source'] is None and
                       Path(row['manifest_path']).resolve().is_relative_to(ROOT)})
    require(packages, 'admission daemon build has no repository packages')
    work.mkdir(parents=True)
    (work / 'source.path').write_text(str(ROOT) + '\n')
    with (work / 'clean.log').open('w') as log:
        subprocess.run(['cargo', '+1.99.1', 'clean',
                        *[arg for package in packages for arg in ('-p', package)]],
                       cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT, check=True)
    with (work / 'build.log').open('w') as log, (work / 'artifacts.jsonl').open('w') as stream:
        subprocess.run(['cargo', '+1.99.1', *CARGO_ARGS], cwd=ROOT, env=environment,
                       stdout=stream, stderr=log, check=True)
    messages = [json.loads(line) for line in (work / 'artifacts.jsonl').read_text().splitlines()]
    artifacts = stock.project_artifacts(messages)
    binaries = [Path(row['executable']) for row in messages if row.get('reason') == 'compiler-artifact' and
                row['target']['name'] == 'tdnsd' and row.get('executable') is not None]
    require(len(binaries) == 1, 'admission daemon executable is ambiguous')
    shutil.copy2(binaries[0], work / 'tdnsd')
    record = dict(schema=1, role='admission', source_commit=commit, runtime_source=runtime,
                  recipe_source_sha256={SELF: recipe}, cleaned_packages=packages, project_artifacts=artifacts,
                  binary_sha256=sha(work / 'tdnsd'), cargo_lock_sha256=sha(ROOT / 'Cargo.lock'),
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '--version'], text=True).strip(),
                  cargo=subprocess.check_output(['cargo', '+1.99.1', '--version'], text=True).strip(),
                  features=FEATURES, profile='dev', environment=BUILD_ENV, cargo_args=CARGO_ARGS,
                  isolated_target=True, exit_code=0, build_log_sha256=sha(work / 'build.log'),
                  clean_log_sha256=sha(work / 'clean.log'), artifact_sha256=sha(work / 'artifacts.jsonl'),
                  source_root_sha256=sha(work / 'source.path'))
    validate(record)
    (work / 'build-record.json').write_text(json.dumps(record, indent=2) + '\n')
    audit(work, record)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--target', type=Path, required=True)
    args = parser.parse_args()
    build(args.work.resolve(), args.target.resolve())
    print('DNSCrypt-enabled admission daemon rebuilt, source-bound and audited.')
