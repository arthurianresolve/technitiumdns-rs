"""Freeze a single-file native observer after recompiling repository packages."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

from compare_policy_lists import require
import native_stock_build as stock
from runtime_source import validate_runtime_source


def build(root, folder, target, ordinary, path, rendered):
    require(target.resolve() not in (root.resolve(), (root / 'target').resolve()),
            'use a separate reference target directory for an observer')
    require(not path.is_absolute() and '..' not in path.parts, 'native observer source path must be repository relative')
    require(not folder.exists(), 'do not overwrite a frozen native observer build')
    validate_runtime_source(ordinary['runtime_source'], root, ordinary['source_commit'])
    folder.mkdir(); checkout = folder / 'checkout'
    subprocess.run(['git', 'worktree', 'add', '--detach', str(checkout), ordinary['source_commit']], cwd=root, check=True)
    (checkout / path).write_bytes(rendered)
    environment = os.environ | stock.BUILD_ENV | dict(CARGO_TARGET_DIR=str(target))
    with (folder / 'clean.log').open('w') as log:
        subprocess.run(['cargo', '+1.99.1', 'clean', *[a for p in ordinary['cleaned_packages'] for a in ('-p', p)]],
                       cwd=checkout, env=environment, stdout=log, stderr=subprocess.STDOUT, check=True)
    with (folder / 'build.log').open('w') as log, (folder / 'artifacts.jsonl').open('w') as stream:
        subprocess.run(['cargo', '+1.99.1', *stock.CARGO_ARGS], cwd=checkout, env=environment,
                       stdout=stream, stderr=log, check=True)
    messages = [json.loads(line) for line in (folder / 'artifacts.jsonl').read_text().splitlines()]
    require(messages[-1] == dict(reason='build-finished', success=True), 'native observer compilation failed')
    artifacts = stock.project_artifacts(messages, checkout)
    require(artifacts == ordinary['project_artifacts'], 'native observer repository compilation set differs from stock')
    binaries = [Path(row['executable']) for row in messages if row.get('reason') == 'compiler-artifact' and
                row['target']['name'] == 'tdnsd' and row.get('executable') is not None]
    require(len(binaries) == 1, 'native observer executable is ambiguous')
    shutil.copy2(binaries[0], folder / 'tdnsd')
    record = dict(schema=1, source_commit=ordinary['source_commit'], path=str(path),
                  overlay_sha256=hashlib.sha256(rendered).hexdigest(), binary_sha256=stock.sha(folder / 'tdnsd'),
                  project_artifacts=artifacts, cargo_args=stock.CARGO_ARGS, environment=stock.BUILD_ENV,
                  rustc=ordinary['rustc'], build_log_sha256=stock.sha(folder / 'build.log'),
                  clean_log_sha256=stock.sha(folder / 'clean.log'), artifact_sha256=stock.sha(folder / 'artifacts.jsonl'))
    validate(root, record, ordinary, rendered)
    return record


def validate(root, record, ordinary, rendered, *, current=True):
    require(type(current) is bool, 'native observer qualification mode must be boolean')
    require(type(record) is dict and type(record.get('schema')) is int and record['schema'] == 1 and
            record['overlay_sha256'] == hashlib.sha256(rendered).hexdigest() and
            record['binary_sha256'] != ordinary['binary_sha256'] and
            json.dumps(record['project_artifacts'], sort_keys=True) == json.dumps(ordinary['project_artifacts'], sort_keys=True) and
            record['cargo_args'] == stock.CARGO_ARGS and record['environment'] == stock.BUILD_ENV and
            record['rustc'] == ordinary['rustc'], 'native observer build identity or compilation differs')
    validate_runtime_source(ordinary['runtime_source'], root, record['source_commit'], require_current=current)


def audit(root, folder, record, ordinary, rendered):
    validate(root, record, ordinary, rendered)
    checkout = folder / 'checkout'
    require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=checkout, text=True).strip() == record['source_commit'] and
            subprocess.check_output(['git', 'diff', 'HEAD', '--name-only'], cwd=checkout, text=True).splitlines() == [record['path']] and
            not subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard'], cwd=checkout, text=True).strip() and
            not subprocess.check_output(['git', 'ls-files', '--others', '--ignored', '--exclude-standard', '--', '.cargo'], cwd=checkout, text=True).strip(),
            'native observer checkout has unrecorded changes')
    require((checkout / record['path']).read_bytes() == rendered, 'native observer retained overlay changed')
    for name, field in (('tdnsd', 'binary_sha256'), ('build.log', 'build_log_sha256'),
                        ('clean.log', 'clean_log_sha256'), ('artifacts.jsonl', 'artifact_sha256')):
        require(stock.sha(folder / name) == record[field], 'native observer retained build artifact changed')
    messages = [json.loads(line) for line in (folder / 'artifacts.jsonl').read_text().splitlines()]
    require(messages[-1] == dict(reason='build-finished', success=True) and
            stock.project_artifacts(messages, checkout) == record['project_artifacts'],
            'native observer retained compiler stream differs')
