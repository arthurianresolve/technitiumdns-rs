#!/usr/bin/env python3
"""Collect isolated QUIC and hybrid-policy operands in listener TLS selection."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
RUST = Path(__file__).with_suffix('.rs')
SOURCE = ROOT / 'crates/tdns-transport/src/tls.rs'
PIN = ROOT / 'evidence/s03/release-instrumentation-a7dd593.json'
TOOLCHAIN = 'nightly-2026-11-09'
FLAGS = '-C instrument-coverage -Z coverage-options=condition'
CASES = ('dot-default', 'doq-default', 'dot-required', 'dot-bad-client')
SITE = {'quic': 33, 'policy': 41}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command, env=None):
    result = subprocess.run(command, cwd=ROOT, env=env, text=True,
                            capture_output=True, check=True)
    return result.stdout


def sites(report):
    found = {}
    owners = set()
    for data in report['data']:
        for function in data['functions']:
            if 'server_config' not in function['name']:
                continue
            for item in function['branches']:
                if (item[0] == 77 and item[1] in SITE.values()
                        and Path(function['filenames'][item[6]]).resolve() == SOURCE):
                    key = next(name for name, column in SITE.items() if column == item[1])
                    if key in found:
                        raise ValueError(f'duplicate listener TLS operand: {key}')
                    owners.add(function['name'])
                    found[key] = {'line': item[0], 'column': item[1],
                                  'compiled_occurrence': function['name'],
                                  'function_count': function['count'],
                                  'true_count': item[4], 'false_count': item[5]}
    if set(found) != set(SITE) or len(owners) != 1:
        raise ValueError(f'listener TLS operand map differs: {sorted(found)}')
    return found


def handshake_site(report):
    found = []
    for data in report['data']:
        for function in data['functions']:
            if 'serve_dot' not in function['name']:
                continue
            for item in function['branches']:
                if (item[0], item[1]) == (117, 24) and Path(
                        function['filenames'][item[6]]).resolve() == SOURCE:
                    found.append((function, item))
    if len(found) != 1:
        raise ValueError(f'listener handshake mapping differs: {len(found)}')
    function, item = found[0]
    return {'line': item[0], 'column': item[1],
            'compiled_occurrence': function['name'],
            'function_count': function['count'],
            'true_count': item[4], 'false_count': item[5]}


def peer():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(['dot'])
    with socket.create_connection(('127.0.0.1', 54102), timeout=1) as tcp:
        tcp.settimeout(1.5)
        try:
            with context.wrap_socket(tcp, server_hostname='s03-coverage.invalid') as secure:
                if secure.version() != 'TLSv1.2' or secure.selected_alpn_protocol() != 'dot':
                    raise ValueError('default DoT negotiated wrong TLS version or ALPN')
                secure.sendall(b'\x00\x0c' + b'\x00' * 12)
                time.sleep(0.1)
                return 'accepted TLSv1.2 dot'
        except ssl.SSLError:
            return 'rejected TLSv1.2'


def observe(binary, case, cert, key, raw):
    command = [str(binary), case, str(cert), str(key)]
    if case == 'doq-default':
        stdout = run(*command, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)))
        if not stdout.startswith('doq-default bound 127.0.0.1:'):
            raise ValueError('DoQ listener did not bind')
        return stdout.strip(), 'bound QUIC listener'
    process = subprocess.Popen(command, cwd=ROOT, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)))
    try:
        ready = process.stdout.readline().strip()
        if ready != f'ready {case}':
            raise ValueError(f'DoT listener did not start: {ready}')
        if case == 'dot-bad-client':
            with socket.create_connection(('127.0.0.1', 54102), timeout=1) as tcp:
                tcp.sendall(b'not TLS')
            verdict = 'rejected malformed client'
        else:
            verdict = peer()
        tail, error = process.communicate(timeout=5)
        expected_count = 1 if case == 'dot-default' else 0
        if process.returncode or error or f'stopped {case} handled {expected_count}' not in tail:
            raise ValueError(f'DoT listener failed: {error}')
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
    expected = {'dot-default': 'accepted TLSv1.2 dot',
                'dot-required': 'rejected TLSv1.2',
                'dot-bad-client': 'rejected malformed client'}[case]
    if verdict != expected:
        raise ValueError(f'{case}: TLS 1.2 verdict differs: {verdict}')
    return ready + '\n' + tail.strip(), verdict


def replay(directory):
    report = json.loads((directory / 'observations.json').read_text())
    binary = directory / 'binary'
    if (sha(binary) != report['binary_sha256'] or sha(SOURCE) != report['source_sha256']
            or sha(RUST) != report['harness_sha256']
            or sha(Path(__file__)) != report['collector_sha256']):
        raise ValueError('listener TLS replay inputs differ')
    llvm = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    for repetition, observations in enumerate(report['repetitions'], 1):
        for case, observation in zip(CASES, observations, strict=True):
            stem = f'{case}-{repetition}'
            raw = directory / f'{stem}.profraw'
            profile = directory / f'{stem}.replay.profdata'
            if sha(raw) != observation['profile_sha256']:
                raise ValueError(f'{stem}: raw profile differs')
            run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
            exported = run(llvm / 'llvm-cov', 'export', binary,
                           f'-instr-profile={profile}', SOURCE)
            decoded = json.loads(exported)
            if (sites(decoded) != observation['sites']
                    or handshake_site(decoded) != observation['handshake_site']):
                raise ValueError(f'{stem}: listener TLS operands differ')
    print(f'replayed eight listener TLS profiles: {directory}')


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
    output = Path(tempfile.mkdtemp(prefix='s03-listener-tls.', dir=ROOT / '.reference'))
    manifest = output / 'Cargo.toml'
    manifest.write_text(f'''[package]
name = "s03-listener-tls"
version = "0.1.0"
edition = "2024"
rust-version = "1.99.1"

[workspace]

[[bin]]
name = "s03-listener-tls"
path = "{RUST}"

[dependencies]
tdns-transport = {{ path = "{ROOT / 'crates/tdns-transport'}" }}
tokio = {{ version = "=1.54.1", features = ["net", "rt", "time"] }}
''')
    target = ROOT / '.reference/s03-nightly-release.zwVtaX/target'
    env = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(target))
    run('cargo', f'+{TOOLCHAIN}', 'build', '--offline', '--release', '--manifest-path',
        str(manifest), env=env)
    binary = target / 'release/s03-listener-tls'
    shutil.copy2(binary, output / 'binary')
    cert, key = output / 'case.pem', output / 'case.key'
    run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
        'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
        '-subj', '/CN=s03-coverage.invalid',
        '-addext', 'subjectAltName=DNS:s03-coverage.invalid',
        '-addext', 'extendedKeyUsage=serverAuth',
        '-addext', 'basicConstraints=CA:FALSE',
        '-keyout', str(key), '-out', str(cert))
    llvm = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    repetitions = []
    for repetition in (1, 2):
        rows = []
        for case in CASES:
            stem = f'{case}-{repetition}'
            raw = output / f'{stem}.profraw'
            profile = output / f'{stem}.profdata'
            stdout, peer_verdict = observe(output / 'binary', case, cert, key, raw)
            run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
            exported = run(llvm / 'llvm-cov', 'export', output / 'binary',
                           f'-instr-profile={profile}', SOURCE)
            (output / f'{stem}.json').write_text(exported)
            decoded = json.loads(exported)
            site = sites(decoded)
            handshake = handshake_site(decoded)
            rows.append({'case': f'S03-LISTENER-TLS-{case.upper()}',
                         'application': 'pass', 'peer_verdict': peer_verdict,
                         'stdout': stdout, 'profile_sha256': sha(raw),
                         'export_sha256': sha(output / f'{stem}.json'), 'sites': site,
                         'handshake_site': handshake})
        repetitions.append(rows)
    counts = [tuple((row['sites'][key]['true_count'], row['sites'][key]['false_count'])
                    for key in ('quic', 'policy')) for row in repetitions[0]]
    if counts != [((0, 1), (0, 1)), ((1, 0), (0, 0)),
                  ((0, 1), (1, 0)), ((0, 1), (0, 1))]:
        raise ValueError(f'listener TLS operand counts differ: {counts}')
    if [(row['handshake_site']['true_count'], row['handshake_site']['false_count'])
            for row in repetitions[0]] != [(1, 0), (0, 0), (0, 1), (0, 1)]:
        raise ValueError('listener handshake counts differ')
    if [[(row['sites'], row['handshake_site']) for row in trial]
            for trial in repetitions][0] != [
            (row['sites'], row['handshake_site']) for row in repetitions[1]]:
        raise ValueError('listener TLS repeated operand counts differ')
    record = {'schema': 'technitiumdns-rs.s03-listener-tls-pairs.v1',
              'crate_tree': tree, 'source_sha256': sha(SOURCE),
              'harness_sha256': sha(RUST), 'collector_sha256': sha(Path(__file__)),
              'binary_sha256': sha(output / 'binary'),
              'profile': 'nightly optimized release harness',
              'repetitions': repetitions,
              'pairs': [{'site': 'S03-TLS-LISTENER.quic.C1',
                         'cases': [repetitions[0][0]['case'], repetitions[0][1]['case']]},
                        {'site': 'S03-TLS-LISTENER.policy.C2',
                         'cases': [repetitions[0][0]['case'], repetitions[0][2]['case']]},
                        {'site': 'S03-EARLY.handshake.C1',
                         'cases': [repetitions[0][0]['case'], repetitions[0][3]['case']]}],
              'daemon_release_credit': False,
              'review_status': 'pending independent review'}
    (output / 'observations.json').write_text(json.dumps(record, indent=2) + '\n')
    print(output / 'observations.json')


if __name__ == '__main__':
    main()
