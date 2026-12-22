#!/usr/bin/env python3
"""Measure isolated UDP destination receive and truncation pairs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
RUST = Path(__file__).with_suffix('.rs')
SOURCE = ROOT / 'crates/tdns-transport/src/udp_destination.rs'
PIN = ROOT / 'evidence/s03/release-instrumentation-a7dd593.json'
TOOLCHAIN = 'nightly-2026-11-09'
FLAGS = '-C instrument-coverage -Z coverage-options=condition'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command, env=None):
    result = subprocess.run(command, cwd=ROOT, env=env, text=True, check=True,
                            capture_output=True)
    return result.stdout


def branch(report, line, marker):
    found = []
    for data in report['data']:
        for function in data['functions']:
            if marker not in function['name']:
                continue
            for item in function['branches']:
                if item[0] == line and Path(function['filenames'][item[6]]).resolve() == SOURCE:
                    found.append((function, item))
    if len(found) != 1:
        raise ValueError(f'receive source mapping is ambiguous: {len(found)}')
    function, item = found[0]
    if function['count'] != 1 or sum(item[4:6]) != 1:
        raise ValueError('receive evaluation was not isolated')
    return {'compiled_occurrence': function['name'], 'line': item[0],
            'column': item[1], 'function_count': function['count'],
            'true_count': item[4], 'false_count': item[5]}


def replay(output):
    report = json.loads((output / 'observations.json').read_text())
    binary = output / 'binary'
    if report['binary_sha256'] != sha(binary) or report['source_sha256'] != sha(SOURCE):
        raise ValueError('replay binary or adapter source differs')
    if report['harness_sha256'] != sha(RUST) or report['collector_sha256'] != sha(Path(__file__)):
        raise ValueError('replay harness or collector differs')
    llvm = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    line = report['observations'][0]['site']['line']
    for repetition, observations in enumerate((report['observations'],
                                                report['repeated_observations']), 1):
        for case, observation in zip(('wildcard', 'concrete', 'truncated'),
                                     observations, strict=True):
            stem = f'{case}-{repetition}'
            raw = output / f'{stem}.profraw'
            profile = output / f'{stem}.replay.profdata'
            if sha(raw) != observation['profile_sha256']:
                raise ValueError(f'{stem}: raw profile differs')
            if (output / f'{stem}.stdout').read_text().strip() != observation['stdout']:
                raise ValueError(f'{stem}: application output differs')
            run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
            export = run(llvm / 'llvm-cov', 'export', binary,
                         f'-instr-profile={profile}', SOURCE)
            if sha(output / f'{stem}.json') != observation['export_sha256']:
                raise ValueError(f'{stem}: original export differs')
            decoded = json.loads(export)
            if branch(decoded, line, 'Destination7receive') != observation['site']:
                raise ValueError(f'{stem}: replay branch differs')
            if observation['truncation_site'] is not None and branch(
                    decoded, 98, 'receive_with_destination') != observation['truncation_site']:
                raise ValueError(f'{stem}: replay truncation branch differs')
    print(f'replayed six isolated UDP receive profiles: {output}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    if args.replay:
        replay(args.replay.resolve())
        return
    pinned = json.loads(PIN.read_text())
    tree = run('git', 'rev-parse', 'HEAD:crates').strip()
    if tree != pinned['crate_tree']:
        raise ValueError('runtime crate tree differs from pinned release source')
    lines = SOURCE.read_text().splitlines()
    line, = [number for number, text in enumerate(lines, 1)
             if text.strip() == 'if self.bound.ip().is_unspecified() {']
    truncation_line, = [number for number, text in enumerate(lines, 1)
                        if text.strip() == 'if message.flags.contains(MsgFlags::MSG_TRUNC) {']
    output = Path(tempfile.mkdtemp(prefix='s03-udp-receive.', dir=ROOT / '.reference'))
    manifest = output / 'Cargo.toml'
    manifest.write_text(f'''[package]
name = "s03-udp-receive"
version = "0.1.0"
edition = "2024"
rust-version = "1.99.1"

[workspace]

[[bin]]
name = "s03-udp-receive"
path = "{RUST}"

[dependencies]
libc = "=0.2.191"
nix = {{ version = "=0.30.1", features = ["net", "uio"] }}
tokio = {{ version = "=1.54.1", features = ["net", "rt", "time"] }}
''')
    llvm = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    target = ROOT / '.reference/s03-nightly-release.zwVtaX/target'
    env = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(target))
    run('cargo', f'+{TOOLCHAIN}', 'build', '--offline', '--release', '--manifest-path',
        str(manifest), env=env)
    binary = target / 'release/s03-udp-receive'
    binary_digest = sha(binary)
    shutil.copy2(binary, output / 'binary')
    observations = []
    repeated = []
    for repetition in (1, 2):
        for case in ('wildcard', 'concrete', 'truncated'):
            stem = f'{case}-{repetition}'
            raw = output / f'{stem}.profraw'
            profile = output / f'{stem}.profdata'
            exported = output / f'{stem}.json'
            stdout = run(binary, case, env=dict(env, LLVM_PROFILE_FILE=str(raw)))
            expected = ('truncated rejected oversized packet\n' if case == 'truncated'
                        else f'{case} received one packet from ')
            if not stdout.startswith(expected):
                raise ValueError(f'{case}: application observation differs')
            (output / f'{stem}.stdout').write_text(stdout)
            run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
            export = run(llvm / 'llvm-cov', 'export', binary,
                         f'-instr-profile={profile}', SOURCE)
            exported.write_text(export)
            decoded = json.loads(export)
            site = branch(decoded, line, 'Destination7receive')
            if (site['true_count'], site['false_count']) != ((0, 1) if case == 'concrete' else (1, 0)):
                raise ValueError(f'{case}: branch outcome differs')
            truncation_site = (branch(decoded, truncation_line, 'receive_with_destination')
                               if case != 'concrete' else None)
            if truncation_site is not None and (
                    truncation_site['true_count'], truncation_site['false_count']) != (
                    (1, 0) if case == 'truncated' else (0, 1)):
                raise ValueError(f'{case}: truncation outcome differs')
            entry = {'case': f'S03-UDP-DEST-RECEIVE-{case.upper()}',
                     'application': 'pass', 'stdout': stdout.strip(),
                     'binary_sha256': binary_digest, 'profile_sha256': sha(raw),
                     'export_sha256': sha(exported), 'site': site,
                     'truncation_site': truncation_site}
            (observations if repetition == 1 else repeated).append(entry)
    if observations[0]['site']['compiled_occurrence'] != observations[1]['site']['compiled_occurrence']:
        raise ValueError('compiled occurrences differ')
    if [row['site'] for row in observations] != [row['site'] for row in repeated]:
        raise ValueError('repeated branch observations differ')
    record = {'schema': 'technitiumdns-rs.s03-udp-destination-harness-pairs.v1',
              'crate_tree': tree, 'source_sha256': sha(SOURCE),
              'harness_sha256': sha(RUST), 'collector_sha256': sha(Path(__file__)),
              'binary_sha256': binary_digest, 'profile': 'nightly optimized release harness',
              'observations': observations, 'repeated_observations': repeated,
              'pairs': [{'site': 'S03-UDP-DEST-D02',
                         'cases': [row['case'] for row in observations[:2]],
                         'verdict': 'eligible harness singleton pair; independent review pending'},
                        {'site': 'S03-UDP-DEST-D05',
                         'cases': [observations[0]['case'], observations[2]['case']],
                         'verdict': 'eligible harness singleton pair; independent review pending'}],
              'daemon_release_credit': False}
    (output / 'observations.json').write_text(json.dumps(record, indent=2) + '\n')
    print(output / 'observations.json')


if __name__ == '__main__':
    main()
