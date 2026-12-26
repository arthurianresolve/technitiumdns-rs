#!/usr/bin/env python3
"""Collect isolated S03 egress and TLS policy pairs in a release-profile harness."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/reference'))

from runtime_source import capture_runtime_source, validate_runtime_source

RUST = ROOT / 'tools/decision-coverage/s03_release_cases.rs'
PEER = ROOT / 'tools/decision-coverage/s03_tls12_peer.py'
EGRESS = ROOT / 'crates/tdns-transport/src/egress.rs'
CRYPTO = ROOT / 'crates/tdns-transport/src/crypto.rs'
TOOLCHAIN = 'nightly-2026-11-09'
FLAGS = '-C instrument-coverage -Z coverage-options=condition'
CASES = (
    'S03-EGRESS-DEADLINE-001', 'S03-EGRESS-DEADLINE-002',
    'S03-TLS-POLICY-001', 'S03-TLS-POLICY-002',
)
TLS_DEFAULT_PEER = 'tls12 accepted TLSv1.2 dot\nclassical13 accepted TLSv1.3 dot'
TLS_REQUIRED_PEER = ('tls12 rejected incompatible handshake\n'
                     'classical13 rejected incompatible handshake')
SELECTORS = (
    ('S03-EGRESS.deadline.C1', EGRESS, 'connect_before',
     'if deadline <= Instant::now() {', 'deadline <= Instant::now()', CASES[:2]),
    ('S03-TLS-POLICY.provider.C1', CRYPTO, 'aws_lc_provider',
     'if policy == TlsKeyExchangePolicy::RequireHybrid {',
     'policy == TlsKeyExchangePolicy::RequireHybrid', CASES[2:]),
    ('S03-TLS-POLICY.version.C1', EGRESS, 'from_pem_with_alpn',
     'let mut config = if policy == TlsKeyExchangePolicy::RequireHybrid {',
     'policy == TlsKeyExchangePolicy::RequireHybrid', CASES[2:]),
    ('S03-TLS-POLICY.digest.C1', CRYPTO, 'trust_digest',
     'if policy == TlsKeyExchangePolicy::RequireHybrid {',
     'policy == TlsKeyExchangePolicy::RequireHybrid', CASES[2:]),
)


def condition_location(text, marker, statement, condition):
    """Resolve one explicit condition in its named, normally formatted function."""
    lines = text.splitlines()
    starts = [i for i, line in enumerate(lines)
              if f'fn {marker}(' in line or f'fn {marker}<' in line]
    if len(starts) != 1:
        raise ValueError(f'{marker}: source function missing or ambiguous')
    start, = starts
    indent = lines[start][:len(lines[start]) - len(lines[start].lstrip())]
    stop = next((i for i in range(start + 1, len(lines)) if lines[i] == indent + '}'), None)
    matches = [] if stop is None else [i for i in range(start + 1, stop)
                                      if lines[i].strip() == statement]
    if len(matches) != 1 or lines[matches[0]].count(condition) != 1:
        raise ValueError(f'{marker}: source condition missing or ambiguous')
    line, = matches
    return line + 1, lines[line].index(condition) + 1


def source_sites():
    return [(site, source, *condition_location(source.read_text(), marker, statement, condition),
             marker, cases) for site, source, marker, statement, condition, cases in SELECTORS]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*args, env=None):
    result = subprocess.run(args, cwd=ROOT, env=env, text=True, check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return result.stdout


def branch(report, source, line, column, marker):
    found = []
    for data in report['data']:
        for fn in data['functions']:
            if marker not in fn['name']:
                continue
            for item in fn['branches']:
                if (item[0], item[1]) == (line, column) and Path(fn['filenames'][item[6]]) == source:
                    if fn['count']:
                        found.append((fn, item))
    if len(found) != 1:
        raise ValueError(f'{source.name}:{line}:{column}: active mapping ambiguous')
    fn, item = found[0]
    if fn['count'] != 1 or sum(item[4:6]) != 1:
        raise ValueError(f'{source.name}:{line}:{column}: case did not isolate one evaluation')
    return {'compiled_occurrence': fn['name'], 'true_count': item[4],
            'false_count': item[5]}


def pair(left, right, site):
    first, second = (row['sites'][site] for row in (left, right))
    if (left['case'] == right['case'] or left['binary_sha256'] != right['binary_sha256']
            or left['profile_sha256'] == right['profile_sha256']
            or left['application'] != right['application'] or left['application'] != 'pass'
            or first['compiled_occurrence'] != second['compiled_occurrence']
            or [first['true_count'], first['false_count']] != [0, 1]
            or [second['true_count'], second['false_count']] != [1, 0]):
        raise ValueError(f'{site}: ineligible pair')
    return {'id': site, 'cases': [left['case'], right['case']],
            'compiled_occurrence': first['compiled_occurrence'],
            'verdict': 'eligible release-profile harness pair; independent review pending'}


def reject(label, action):
    try:
        action()
    except ValueError:
        return label
    raise ValueError(f'negative control passed: {label}')


def manifest(root):
    return f'''[package]
name = "s03-release-cases"
version = "0.1.0"
edition = "2024"
rust-version = "1.99.1"

[workspace]

[dependencies]
tdns-transport = {{ path = "{root / 'crates/tdns-transport'}" }}
tokio = {{ version = "=1.54.1", features = ["net", "rt", "time"] }}
'''


def observe(binary, case, pem, key, out):
    raw = out / f'{case}.profraw'
    peer_output = None
    peer = None
    try:
        if case.startswith('S03-TLS'):
            peer = subprocess.Popen(['python3', str(PEER), str(pem), str(key)], cwd=ROOT,
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if peer.stdout.readline().strip() != 'ready':
                raise ValueError('synthetic TLS peer was not ready')
        command = [str(binary), case]
        if peer:
            command.append(str(pem))
        stdout = run(*command, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)))
        if peer:
            response, error = peer.communicate(timeout=5)
            if peer.returncode or error:
                raise ValueError('synthetic TLS peer failed')
            peer_output = response.strip()
    finally:
        if peer and peer.poll() is None:
            peer.kill()
            peer.communicate()
    (out / f'{case}.stdout').write_text(stdout)
    expected = {
        CASES[0]: 'connected 127.0.0.1:54099',
        CASES[1]: 'timeout no-connection 127.0.0.1:54099',
        CASES[2]: 'accepted-tls12 accepted-classical13 digest',
        CASES[3]: 'rejected-tls12 rejected-classical13 digest',
    }[case]
    if not stdout.startswith(f'{case} {expected} ' if 'digest' in expected else f'{case} {expected}\n'):
        raise ValueError(f'{case}: application observation differs')
    if case == CASES[2] and peer_output != TLS_DEFAULT_PEER:
        raise ValueError('default TLS policy peer did not negotiate both classical routes')
    if case == CASES[3] and peer_output != TLS_REQUIRED_PEER:
        raise ValueError('required hybrid policy peer did not reject both classical routes')
    if case.startswith('S03-TLS'):
        suffix = b'\0tls-key-exchange:require-hybrid' if case == CASES[3] else b''
        expected_digest = hashlib.sha256(pem.read_bytes() + suffix).hexdigest()
        if stdout.strip().split()[-1] != expected_digest:
            raise ValueError('TLS trust digest differs from independent calculation')
    return raw, stdout, peer_output


def replay(out):
    original = json.loads((out / 'observations.json').read_text())
    if original['schema'] != 'technitiumdns-rs.s03-release-profile-pairs.v2':
        raise ValueError('current replay requires source-bound v2 evidence')
    validate_runtime_source(original['runtime_source'], ROOT, original['runtime_commit'])
    if original['crate_tree'] != run('git', 'rev-parse', 'HEAD:crates').strip():
        raise ValueError('runtime crate tree changed')
    for name, digest in original['inputs'].items():
        if sha(ROOT / name) != digest:
            raise ValueError(f'coverage input changed: {name}')
    rows = [json.loads(line) for line in (out / 'build.jsonl').read_text().splitlines()
            if line.startswith('{')]
    if len([row for row in rows if row.get('reason') == 'compiler-artifact'
            and row.get('executable') and row['target']['name'] == 's03-release-cases']) != 1:
        raise ValueError('measured binary build record missing')
    binary = out / 'measured-binary'
    if (sha(binary) != original['build']['binary_sha256']
            or sha(out / 'build.jsonl') != original['build']['build_log_sha256']
            or sha(out / 'harness/Cargo.lock') != original['build']['harness_lock_sha256']
            or sha(out / 'case.pem') != original['build']['certificate_sha256']):
        raise ValueError('build or certificate identity differs')
    llvm = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    llvm = llvm / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    restored = []
    clean = Path(tempfile.mkdtemp(prefix='s03-release-replay.', dir=ROOT / '.reference'))
    for row in original['observations']:
        case = row['case']
        raw = out / f'{case}.profraw'
        stdout = out / f'{case}.stdout'
        if (row['binary_sha256'] != sha(binary) or row['profile_sha256'] != sha(raw)
                or row['stdout_sha256'] != sha(stdout)
                or row['application_output'] != stdout.read_text().strip()):
            raise ValueError(f'{case}: raw evidence identity differs')
        profile = clean / f'{case}.profdata'
        run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
        coverage = run(llvm / 'llvm-cov', 'export', binary,
                       f'-instr-profile={profile}', EGRESS, CRYPTO)
        if hashlib.sha256(coverage.encode()).hexdigest() != row['export_sha256']:
            raise ValueError(f'{case}: coverage export changed')
        report = json.loads(coverage)
        sites = {site: branch(report, source, line, col, marker)
                 for site, source, line, col, marker, cases in source_sites() if case in cases}
        if sites != row['sites']:
            raise ValueError(f'{case}: compiled mapping changed')
        if case.startswith('S03-TLS'):
            suffix = b'\0tls-key-exchange:require-hybrid' if case == CASES[3] else b''
            digest = hashlib.sha256((out / 'case.pem').read_bytes() + suffix).hexdigest()
            expected_peer = TLS_DEFAULT_PEER if case == CASES[2] else TLS_REQUIRED_PEER
            if (row['application_output'].split()[-1] != digest
                    or row['peer_observation'] != expected_peer):
                raise ValueError(f'{case}: TLS application observation changed')
        elif row['application_output'] != {
                CASES[0]: f'{CASES[0]} connected 127.0.0.1:54099',
                CASES[1]: f'{CASES[1]} timeout no-connection 127.0.0.1:54099',
        }[case]:
            raise ValueError(f'{case}: TCP application observation changed')
        restored.append(row)
    pairs = [pair(*[row for row in restored if row['case'] in cases], site)
             for site, _, _, _, _, cases in source_sites()]
    if pairs != original['pairs'] or len(restored) != len(CASES):
        raise ValueError('reconstructed pairs differ')
    print(json.dumps({'replay': str(clean), 'pairs': [row['id'] for row in pairs]}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target-dir', type=Path)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    if args.replay:
        replay(args.replay.resolve())
        return
    (ROOT / '.reference').mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='s03-release-cases.', dir=ROOT / '.reference'))
    print(f'S03 release-profile case directory {out}', flush=True)
    commit = run('git', 'rev-parse', 'HEAD').strip()
    snapshot = capture_runtime_source(ROOT, commit)
    locations = source_sites()
    sources = (RUST, PEER, EGRESS, CRYPTO, ROOT / 'Cargo.lock', Path(__file__))
    before = {str(path.relative_to(ROOT)): sha(path) for path in sources}
    harness = out / 'harness'
    (harness / 'src').mkdir(parents=True)
    shutil.copyfile(RUST, harness / 'src/main.rs')
    (harness / 'Cargo.toml').write_text(manifest(ROOT))
    shutil.copyfile(ROOT / 'Cargo.lock', harness / 'Cargo.lock')
    run('cargo', f'+{TOOLCHAIN}', 'metadata', '--offline', '--format-version=1',
        '--manifest-path', str(harness / 'Cargo.toml'))
    root_packages = {(row['name'], row['version']) for row in
                     tomllib.loads((ROOT / 'Cargo.lock').read_text())['package']}
    harness_packages = {(row['name'], row['version']) for row in
                        tomllib.loads((harness / 'Cargo.lock').read_text())['package']}
    if harness_packages - root_packages - {('s03-release-cases', '0.1.0')}:
        raise ValueError('harness dependency versions differ from workspace lockfile')
    target = args.target_dir.resolve() if args.target_dir else out / 'target'
    env = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(target),
               LLVM_PROFILE_FILE=str(out / 'build-%m-%p.profraw'))
    build = run('cargo', f'+{TOOLCHAIN}', 'build', '--release', '--locked', '--offline',
                '--manifest-path', str(harness / 'Cargo.toml'), '--message-format=json', env=env)
    (out / 'build.jsonl').write_text(build)
    rows = [json.loads(line) for line in build.splitlines() if line.startswith('{')]
    built_binary, = [Path(row['executable']) for row in rows if row.get('reason') == 'compiler-artifact'
                     and row.get('executable') and row['target']['name'] == 's03-release-cases']
    binary = out / 'measured-binary'
    shutil.copy2(built_binary, binary)
    if before != {str(path.relative_to(ROOT)): sha(path) for path in sources}:
        raise ValueError('source changed during collection')
    key, pem = out / 'case.key', out / 'case.pem'
    run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
        'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
        '-subj', '/CN=s03-coverage.invalid',
        '-addext', 'subjectAltName=DNS:s03-coverage.invalid',
        '-addext', 'extendedKeyUsage=serverAuth',
        '-addext', 'basicConstraints=CA:FALSE',
        '-keyout', str(key), '-out', str(pem))
    llvm = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    llvm = llvm / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    observations = []
    for case in CASES:
        raw, stdout, peer_output = observe(binary, case, pem, key, out)
        profile, exported = (out / f'{case}.{ext}' for ext in ('profdata', 'json'))
        run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
        coverage = run(llvm / 'llvm-cov', 'export', binary,
                       f'-instr-profile={profile}', EGRESS, CRYPTO)
        exported.write_text(coverage)
        report = json.loads(coverage)
        sites = {site: branch(report, source, line, col, marker)
                 for site, source, line, col, marker, cases in locations if case in cases}
        observations.append({'case': case, 'application': 'pass',
                             'application_output': stdout.strip(),
                             'peer_observation': peer_output,
                             'binary_sha256': sha(binary), 'profile_sha256': sha(raw),
                             'stdout_sha256': sha(out / f'{case}.stdout'),
                             'export_sha256': sha(exported), 'sites': sites})
    if len({row['profile_sha256'] for row in observations}) != len(CASES):
        raise ValueError('profiles were merged or reused')
    pairs = [pair(*[row for row in observations if row['case'] in cases], site)
             for site, _, _, _, _, cases in locations]
    controls = []
    changed = json.loads(json.dumps(observations))
    changed[1]['binary_sha256'] = 'wrong'
    controls.append(reject('wrong binary', lambda: pair(changed[0], changed[1], locations[0][0])))
    changed = json.loads(json.dumps(observations))
    changed[1]['case'] = changed[0]['case']
    controls.append(reject('same case', lambda: pair(changed[0], changed[1], locations[0][0])))
    changed = json.loads(json.dumps(observations))
    changed[1]['profile_sha256'] = changed[0]['profile_sha256']
    controls.append(reject('reused profile', lambda: pair(changed[0], changed[1], locations[0][0])))
    changed = json.loads(json.dumps(observations))
    changed[1]['sites'][locations[0][0]]['compiled_occurrence'] = 'wrong'
    controls.append(reject('wrong occurrence', lambda: pair(changed[0], changed[1], locations[0][0])))
    changed = json.loads(json.dumps(observations))
    changed[1]['sites'][locations[0][0]]['true_count'] = 0
    controls.append(reject('lost outcome', lambda: pair(changed[0], changed[1], locations[0][0])))
    changed = json.loads(json.dumps(observations))
    changed[1]['application'] = 'failed'
    controls.append(reject('failed application', lambda: pair(changed[0], changed[1], locations[0][0])))
    merged = out / 'merged.profdata'
    run(llvm / 'llvm-profdata', 'merge', out / f'{CASES[0]}.profraw',
        out / f'{CASES[1]}.profraw', '-o', merged)
    merged_report = json.loads(run(llvm / 'llvm-cov', 'export', binary,
                                   f'-instr-profile={merged}', EGRESS))
    controls.append(reject('merged cases', lambda: branch(
        merged_report, *locations[0][1:5])))
    validate_runtime_source(snapshot, ROOT, commit)
    if before != {str(path.relative_to(ROOT)): sha(path) for path in sources}:
        raise ValueError('source changed during measurement')
    result = {'schema': 'technitiumdns-rs.s03-release-profile-pairs.v2',
              'runtime_commit': commit, 'runtime_source': snapshot,
              'crate_tree': run('git', 'rev-parse', 'HEAD:crates').strip(),
              'source_sites': [dict(id=site, path=str(source.relative_to(ROOT)), line=line,
                                    column=col, function=marker)
                               for site, source, line, col, marker, _ in locations],
              'build': {'compiler': run('rustc', f'+{TOOLCHAIN}', '--version', '--verbose').splitlines(),
                        'flags': FLAGS, 'profile': 'release', 'target': 'x86_64-unknown-linux-gnu',
                        'binary_sha256': sha(binary), 'build_log_sha256': sha(out / 'build.jsonl'),
                        'harness_lock_sha256': sha(harness / 'Cargo.lock'),
                        'certificate_sha256': sha(pem)},
              'inputs': before, 'observations': observations, 'pairs': pairs,
              'controls_rejected': controls,
              'scope_limit': 'Separate release-profile harness binary; not tdnsd release coverage or a complete S03 denominator.',
              'review_status': 'pending independent review'}
    (out / 'observations.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'run': str(out), 'pairs': [row['id'] for row in pairs],
                      'controls_rejected': controls}, indent=2))


if __name__ == '__main__':
    main()
