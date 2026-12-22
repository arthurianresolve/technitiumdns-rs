#!/usr/bin/env python3
"""Collect one-call S03 outbound source validation branch profiles."""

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
SOURCE = ROOT / 'crates/tdns-transport/src/egress.rs'
PIN = ROOT / 'evidence/s03/release-instrumentation-a7dd593.json'
SCOPE = ROOT / 'evidence/s03/release-scope-candidates-a7dd593.json'
TOOLCHAIN = 'nightly-2026-11-09'
FLAGS = '-C instrument-coverage -Z coverage-options=condition'
CASES = (
    ('ipv4-valid', True), ('ipv4-unspecified', False),
    ('ipv4-multicast', False), ('ipv4-broadcast', False),
    ('ipv6-valid', True), ('ipv6-unspecified', False),
    ('ipv6-multicast', False), ('ipv6-mapped', False),
    ('ipv6-linklocal-zero', False), ('ipv6-linklocal-scoped', True),
    ('ipv6-port', False), ('ipv6-flowinfo', False),
)
PAIRS = (
    ('ipv4-unspecified', '180:34', 'ipv4-valid', 'ipv4-unspecified'),
    ('ipv4-multicast', '180:57', 'ipv4-valid', 'ipv4-multicast'),
    ('ipv4-broadcast', '180:78', 'ipv4-valid', 'ipv4-broadcast'),
    ('ipv6-unspecified', '183:17', 'ipv6-valid', 'ipv6-unspecified'),
    ('ipv6-multicast', '184:24', 'ipv6-valid', 'ipv6-multicast'),
    ('ipv6-mapped', '185:24', 'ipv6-valid', 'ipv6-mapped'),
    ('ipv6-linklocal', '186:25', 'ipv6-valid', 'ipv6-linklocal-zero'),
    ('ipv6-scope', '186:55', 'ipv6-linklocal-scoped', 'ipv6-linklocal-zero'),
    ('ipv6-port', '187:24', 'ipv6-valid', 'ipv6-port'),
    ('ipv6-flowinfo', '188:24', 'ipv6-valid', 'ipv6-flowinfo'),
)
DECISIONS = (
    ('ipv4-invalid', '180:12', 'ipv4-valid', 'ipv4-unspecified'),
    ('ipv6-invalid', '181:16', 'ipv6-valid', 'ipv6-unspecified'),
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command, env=None):
    result = subprocess.run(command, cwd=ROOT, env=env, text=True,
                            capture_output=True, check=True)
    return result.stdout


def expected_sites():
    report = json.loads(SCOPE.read_text())
    return {f'{row["line"]}:{row["column"]}' for row in
            report['scopes']['S03-EGRESS']['sites']
            if row['path'] == 'crates/tdns-transport/src/egress.rs'
            and 180 <= row['line'] <= 188}


def sites(report, expected):
    found = {}
    for data in report['data']:
        for function in data['functions']:
            if 'OutboundSources3new' not in function['name']:
                continue
            for item in function['branches']:
                if (180 <= item[0] <= 188
                        and Path(function['filenames'][item[6]]).resolve() == SOURCE):
                    key = f'{item[0]}:{item[1]}'
                    if key in found:
                        raise ValueError(f'duplicate outbound source site: {key}')
                    found[key] = {'compiled_occurrence': function['name'],
                                  'function_count': function['count'],
                                  'true_count': item[4], 'false_count': item[5]}
    if (set(found) != expected or found['180:12']['function_count'] != 1
            or any(site['function_count'] > 1 or site['true_count'] + site['false_count']
                   > site['function_count'] for site in found.values())):
        raise ValueError(f'outbound source compiled map differs: {sorted(found)}')
    return found


def select_pairs(observations, definitions):
    rows = {case: row for (case, _), row in zip(CASES, observations, strict=True)}
    pairs = []
    for name, location, accepted, rejected in definitions:
        left, right = rows[accepted], rows[rejected]
        first, second = left['site'][location], right['site'][location]
        if (left['application'] != 'accepted'
                or right['application'] != 'rejected invalid source'
                or first['compiled_occurrence'] != second['compiled_occurrence']
                or first['function_count'] != 1 or second['function_count'] != 1
                or (first['true_count'], first['false_count']) != (0, 1)
                or (second['true_count'], second['false_count']) != (1, 0)):
            raise ValueError(f'{name}: pair does not isolate a compiled site')
        pairs.append({'id': f'S03-EGRESS-SOURCE.{name}.C1',
                      'location': location,
                      'cases': [left['case'], right['case']],
                      'compiled_occurrence': first['compiled_occurrence'],
                      'method': 'masking pair; skipped later operands remain distinct',
                      'review_status': 'pending independent review'})
    return pairs


def replay(directory):
    report = json.loads((directory / 'observations.json').read_text())
    binary = directory / 'binary'
    if (sha(binary) != report['binary_sha256']
            or sha(SOURCE) != report['source_sha256']
            or sha(RUST) != report['harness_sha256']
            or sha(Path(__file__)) != report['collector_sha256']
            or sha(SCOPE) != report['scope_map_sha256']):
        raise ValueError('outbound source replay inputs differ')
    llvm = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    expected = expected_sites()
    for repetition, observations in enumerate(report['repetitions'], 1):
        for (case, _), observation in zip(CASES, observations, strict=True):
            stem = f'{case}-{repetition}'
            raw = directory / f'{stem}.profraw'
            profile = directory / f'{stem}.replay.profdata'
            if sha(raw) != observation['profile_sha256']:
                raise ValueError(f'{stem}: raw profile differs')
            run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
            exported = run(llvm / 'llvm-cov', 'export', binary,
                           f'-instr-profile={profile}', SOURCE)
            if (hashlib.sha256(exported.encode()).hexdigest() != observation['export_sha256']
                    or sites(json.loads(exported), expected) != observation['site']):
                raise ValueError(f'{stem}: replay branch record differs')
        if (select_pairs(observations, PAIRS) != report['pairs']
                or select_pairs(observations, DECISIONS) != report['decision_outcomes']):
            raise ValueError('outbound source pair selection differs')
    print(f'replayed {len(CASES) * 2} outbound source profiles: {directory}')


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
    output = Path(tempfile.mkdtemp(prefix='s03-egress-validation.', dir=ROOT / '.reference'))
    manifest = output / 'Cargo.toml'
    manifest.write_text(f'''[package]
name = "s03-egress-validation"
version = "0.1.0"
edition = "2024"
rust-version = "1.99.1"

[workspace]

[[bin]]
name = "s03-egress-validation"
path = "{RUST}"

[dependencies]
tdns-transport = {{ path = "{ROOT / 'crates/tdns-transport'}" }}
''')
    target = ROOT / '.reference/s03-nightly-release.zwVtaX/target'
    env = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(target))
    run('cargo', f'+{TOOLCHAIN}', 'build', '--offline', '--release', '--manifest-path',
        str(manifest), env=env)
    binary = target / 'release/s03-egress-validation'
    shutil.copy2(binary, output / 'binary')
    llvm = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    expected = expected_sites()
    repetitions = []
    for repetition in (1, 2):
        rows = []
        for case, valid in CASES:
            stem = f'{case}-{repetition}'
            raw = output / f'{stem}.profraw'
            profile = output / f'{stem}.profdata'
            stdout = run(output / 'binary', case,
                         env=dict(os.environ, LLVM_PROFILE_FILE=str(raw))).strip()
            verdict = 'accepted' if valid else 'rejected invalid source'
            if stdout != f'{case} {verdict}':
                raise ValueError(f'{case}: application observation differs')
            run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
            exported = run(llvm / 'llvm-cov', 'export', output / 'binary',
                           f'-instr-profile={profile}', SOURCE)
            rows.append({'case': f'S03-EGRESS-SOURCE-{case.upper()}',
                         'application': verdict,
                         'profile_sha256': sha(raw),
                         'export_sha256': hashlib.sha256(exported.encode()).hexdigest(),
                         'site': sites(json.loads(exported), expected)})
        repetitions.append(rows)
    if [row['site'] for row in repetitions[0]] != [row['site'] for row in repetitions[1]]:
        raise ValueError('outbound source repeats differ')
    pairs = select_pairs(repetitions[0], PAIRS)
    decisions = select_pairs(repetitions[0], DECISIONS)
    report = {'schema': 'technitiumdns-rs.s03-egress-source-profiles.v1',
              'crate_tree': tree, 'source_sha256': sha(SOURCE),
              'harness_sha256': sha(RUST), 'collector_sha256': sha(Path(__file__)),
              'scope_map_sha256': sha(SCOPE), 'binary_sha256': sha(output / 'binary'),
              'profile': 'nightly optimized release harness',
              'repetitions': repetitions, 'pairs': pairs,
              'decision_outcomes': decisions,
              'daemon_release_credit': False,
              'review_status': 'pending independent review'}
    (output / 'observations.json').write_text(json.dumps(report, indent=2) + '\n')
    print(output / 'observations.json')


if __name__ == '__main__':
    main()
