#!/usr/bin/env python3
"""Bind a clean condition build and its startup export to the measured revision."""
import argparse
import json
import os
from pathlib import Path
import subprocess

from s03_refresh_inventory import ROOT, require, run, sha
from runtime_source import capture_runtime_source

NIGHTLY = '+nightly-2026-11-09'
FLAGS = '-C instrument-coverage -Z coverage-options=condition'
ENV = {'CARGO_INCREMENTAL': '0', 'CARGO_PROFILE_RELEASE_DEBUG': '0'}


def build(work):
    commit = run('git', 'rev-parse', 'HEAD').decode().strip()
    capture_runtime_source(ROOT, commit)
    require(not any(os.environ.get(key) for key in ('CARGO_ENCODED_RUSTFLAGS', 'RUSTC_WRAPPER',
            'RUSTC_WORKSPACE_WRAPPER', 'CARGO_BUILD_TARGET', 'RUSTC')), 'unrecorded compiler override')
    work.mkdir(mode=0o700)
    env = os.environ | ENV | dict(CARGO_TARGET_DIR=str(work/'target'), RUSTFLAGS=FLAGS,
                                  LLVM_PROFILE_FILE=str(work/'compiler-%m-%p.profraw'))
    with (work/'artifacts.jsonl').open('wb') as stream, (work/'build.log').open('wb') as log:
        subprocess.run(['cargo', NIGHTLY, 'build', '--release', '--locked', '--offline', '-p', 'tdnsd',
                        '--message-format=json'], cwd=ROOT, env=env, stdout=stream, stderr=log, check=True)
    env['LLVM_PROFILE_FILE'] = str(work/'inventory.profraw')
    with (work/'startup.stdout').open('wb') as out, (work/'startup.stderr').open('wb') as err:
        subprocess.run([work/'target/release/tdnsd', '--help'], cwd=ROOT, env=env, stdout=out, stderr=err, check=True)
    record(work, commit)


def record(work, commit):
    runtime = capture_runtime_source(ROOT, commit)
    require(run('git', 'rev-parse', commit).decode().strip() == commit, 'use the full source commit')
    events = [json.loads(line) for line in (work/'artifacts.jsonl').read_bytes().splitlines()]
    artifacts = [row for row in events if row['reason'] == 'compiler-artifact'
                 and Path(row['manifest_path']).is_relative_to(ROOT)]
    require(events[-1] == dict(reason='build-finished', success=True) and artifacts
            and all(row['fresh'] is False for row in artifacts), 'missing or reused project build')
    binary = work/'target/release/tdnsd'
    daemon, = [row for row in artifacts if row['executable']]
    fingerprint, = (work/'target/release/build/tdnsd').glob('*/fingerprint/bin-tdnsd.json')
    require(json.loads(fingerprint.read_bytes())['rustflags'] == FLAGS.split(), 'condition flags differ')
    require(daemon['executable'] == str(binary) and daemon['features'] == []
            and daemon['profile']['opt_level'] == '3', 'unexpected daemon or feature selection')
    llvm = Path(run('rustc', NIGHTLY, '--print', 'sysroot').decode().strip())/'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    raw = work/'inventory.profraw'
    profile = work/'inventory.profdata'
    subprocess.run([llvm/'llvm-profdata', 'merge', '-sparse', raw, '-o', profile], check=True)
    with (work/'export.json').open('wb') as output:
        subprocess.run([llvm/'llvm-cov', 'export', binary, f'-instr-profile={profile}',
                        ROOT/'crates', ROOT/'vendor'], stdout=output, check=True)
    retained = ('inventory.profraw', 'inventory.profdata', 'export.json', 'build.log',
                'startup.stdout', 'startup.stderr', 'target/release/tdnsd.d', 'artifacts.jsonl')
    build = dict(schema=1, case_id='S03-CURRENT-REFRESH-001', source_commit=commit, runtime_source=runtime,
                 configuration='Linux x86_64 default-feature optimized tdnsd; optional condition mapper; no pair or denominator credit',
                 compiler=run('rustc', NIGHTLY, '-vV').decode().strip(), flags=FLAGS, env=ENV,
                 binary_sha256=sha(binary), lock_sha256=sha(ROOT/'Cargo.lock'),
                 retained_sha256={path: sha(work/path) for path in retained},
                 llvm_sha256={tool: sha(llvm/tool) for tool in ('llvm-cov', 'llvm-profdata', 'llvm-readobj')})
    with (work/'build.json').open('x') as output:
        output.write(json.dumps(build, indent=2)+'\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    args = parser.parse_args()
    build(args.work.resolve())
