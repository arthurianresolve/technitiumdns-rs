#!/usr/bin/env python3
"""Capture source-bound listener TLS and handshake outcomes on current runtime."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import tomllib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/reference'))

from runtime_source import capture_runtime_source, objects, validate_runtime_source

RUST = ROOT / 'tools/decision-coverage/s03_listener_tls_cases.rs'
SOURCE = ROOT / 'crates/tdns-transport/src/tls.rs'
COLLECTOR = Path(__file__).resolve()
TOOLCHAIN = 'nightly-2026-11-09'
FLAGS = '-C instrument-coverage -Z coverage-options=condition'
CASES = ('dot-default', 'doq-default', 'dot-required', 'dot-bad-client', 'dot-timeout')
EXPECTED_PEER = ('accepted TLSv1.2 dot', 'bound QUIC listener',
                 'rejected TLSv1.2', 'rejected malformed client',
                 'timed out waiting for TLS handshake')
SELECTOR_NAMES = ('S03-TLS-LISTENER.quic.C1', 'S03-TLS-LISTENER.policy.C2')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(*command, env=None, timeout=30):
    result = subprocess.run(command, cwd=ROOT, env=env, text=True,
                            capture_output=True, check=True, timeout=timeout)
    return result.stdout


def condition_sites(text):
    lines = text.splitlines()
    matches = [(number, line) for number, line in enumerate(lines, 1)
               if line.strip() == ('let versions: &[_] = if quic || '
                                   'self.policy == TlsKeyExchangePolicy::RequireHybrid {')]
    require(len(matches) == 1, 'listener TLS version condition is missing or ambiguous')
    number, line = matches[0]
    return {
        'quic': dict(line=number, column=line.index('quic') + 1),
        'policy': dict(line=number, column=line.index('self.policy ==') + 1),
    }


def handshake_start(text):
    matches = [(number, line) for number, line in enumerate(text.splitlines(), 1)
               if line.strip().startswith('let handshake = timeout(')
               and 'acceptor.accept(stream)' in line]
    require(len(matches) == 1, 'listener TLS handshake result is missing or ambiguous')
    return matches[0][0]


def source_branch(report, location, name):
    found = []
    for data in report['data']:
        for function in data['functions']:
            for item in function['branches']:
                path = Path(function['filenames'][item[6]]).resolve()
                if path == SOURCE and (item[0], item[1]) == (location['line'], location['column']):
                    found.append((function, item))
    require(len(found) == 1, f'listener TLS {name} compiled occurrence is ambiguous')
    function, item = found[0]
    require(type(function['count']) is int and function['count'] >= 0
            and all(type(value) is int and value >= 0 for value in item[4:6]),
            f'listener TLS {name} counters are malformed')
    return dict(line=item[0], column=item[1], compiled_occurrence=function['name'],
                function_count=function['count'], true_count=item[4], false_count=item[5])


def sites(report, selected):
    return {name: source_branch(report, location, name)
            for name, location in selected.items()}


def handshake_branches(report, start):
    found = {}
    for data in report['data']:
        for function in data['functions']:
            if 'serve_dot_with_admission' not in function['name']:
                continue
            for item in function['branches']:
                path = Path(function['filenames'][item[6]]).resolve()
                if path == SOURCE and start <= item[0] <= start + 12:
                    key = f'{item[0]}:{item[1]}'
                    require(key not in found, 'listener handshake branch is duplicated')
                    require(type(function['count']) is int and function['count'] >= 0
                            and all(type(value) is int and value >= 0 for value in item[4:6]),
                            'listener handshake counters are malformed')
                    found[key] = dict(line=item[0], column=item[1],
                                      compiled_occurrence=function['name'],
                                      function_count=function['count'],
                                      true_count=item[4], false_count=item[5])
    return [found[key] for key in sorted(found, key=lambda value: tuple(map(int, value.split(':'))))]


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
                require(secure.version() == 'TLSv1.2' and secure.selected_alpn_protocol() == 'dot',
                        'default DoT negotiated wrong TLS version or ALPN')
                secure.sendall(b'\x00\x0c' + b'\x00' * 12)
                time.sleep(0.1)
                return 'accepted TLSv1.2 dot'
        except ssl.SSLError:
            return 'rejected TLSv1.2'


def observe(binary, case, cert, key, raw):
    command = [str(binary), case, str(cert), str(key)]
    profile_env = dict(os.environ, LLVM_PROFILE_FILE=str(raw))
    if case == 'doq-default':
        stdout = run(*command, env=profile_env)
        require(stdout.startswith('doq-default bound 127.0.0.1:'),
                'DoQ listener did not bind')
        return stdout.strip(), 'bound QUIC listener'
    process = subprocess.Popen(command, cwd=ROOT, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env=profile_env)
    try:
        ready = process.stdout.readline().strip()
        require(ready == f'ready {case}', f'DoT listener did not start: {ready}')
        if case == 'dot-bad-client':
            with socket.create_connection(('127.0.0.1', 54102), timeout=1) as tcp:
                tcp.sendall(b'not TLS')
            verdict = 'rejected malformed client'
        elif case == 'dot-timeout':
            with socket.create_connection(('127.0.0.1', 54102), timeout=1):
                time.sleep(0.25)
            verdict = 'timed out waiting for TLS handshake'
        else:
            verdict = peer()
        tail, error = process.communicate(timeout=5)
        expected_count = 1 if case == 'dot-default' else 0
        require(process.returncode == 0 and not error
                and f'stopped {case} handled {expected_count}' in tail,
                f'DoT listener failed: {error}')
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
    require(verdict == {'dot-default': 'accepted TLSv1.2 dot',
                        'dot-required': 'rejected TLSv1.2',
                        'dot-bad-client': 'rejected malformed client',
                        'dot-timeout': 'timed out waiting for TLS handshake'}[case],
            f'{case}: TLS peer outcome differs')
    return ready + '\n' + tail.strip(), verdict


def inputs(commit):
    paths = (SOURCE, RUST, COLLECTOR, ROOT / 'Cargo.toml', ROOT / 'Cargo.lock',
             ROOT / 'rust-toolchain.toml')
    result = {path.relative_to(ROOT).as_posix(): sha(path) for path in paths}
    for name, expected in result.items():
        actual = hashlib.sha256(subprocess.check_output(
            ['git', 'show', f'{commit}:{name}'], cwd=ROOT)).hexdigest()
        require(actual == expected, f'listener TLS capture input is not committed: {name}')
    return result


def replay(directory):
    record = json.loads((directory / 'observations.json').read_bytes())
    commit = record['runtime_commit']
    validate_runtime_source(record['runtime_source'], ROOT, commit)
    require(record['collector_sha256'] == sha(Path(__file__))
            and record['harness_sha256'] == sha(RUST),
            'listener TLS replay collector or harness differs')
    for path, digest in record['inputs_sha256'].items():
        require(sha(ROOT / path) == digest, f'listener TLS replay source differs: {path}')
    build = record['build']
    for name, key in (('binary', 'binary_sha256'), ('build.jsonl', 'build_log_sha256'),
                      ('Cargo.lock', 'lock_sha256'), ('Cargo.toml', 'manifest_sha256'),
                      ('case.pem', 'certificate_sha256')):
        require(sha(directory / name) == build[key], f'listener TLS retained {name} differs')
    artifacts = [json.loads(line) for line in (directory / 'build.jsonl').read_text().splitlines()
                 if line.startswith('{')]
    artifact, = [item for item in artifacts if item.get('reason') == 'compiler-artifact'
                 and item.get('executable') and item['target']['name'] == 's03-listener-tls-current']
    require(artifact['fresh'] is False, 'listener TLS raw audit found reused harness build')
    llvm = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    selected = condition_sites(SOURCE.read_text())
    start = handshake_start(SOURCE.read_text())
    for repetition, rows in enumerate(record['repetitions'], 1):
        for case, row in zip(CASES, rows, strict=True):
            stem = f'{case}-{repetition}'
            raw = directory / f'{stem}.profraw'
            profile = directory / f'{stem}.replay.profdata'
            require(sha(raw) == row['profile_sha256'], f'{stem}: listener TLS raw profile differs')
            run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
            exported = run(llvm / 'llvm-cov', 'export', directory / 'binary',
                           f'-instr-profile={profile}', SOURCE)
            require(hashlib.sha256(exported.encode()).hexdigest() == row['export_sha256'],
                    f'{stem}: listener TLS export differs')
            decoded = json.loads(exported)
            require(sites(decoded, selected) == row['sites']
                    and handshake_branches(decoded, start) == row['handshake_branches'],
                    f'{stem}: listener TLS compiled branch observations differ')
    print(f'replayed ten current-source listener TLS profiles: {directory}')


def capture(target, output_dir):
    commit = run('git', 'rev-parse', 'HEAD').strip()
    runtime = capture_runtime_source(ROOT, commit)
    source_inputs = inputs(commit)
    output = Path(tempfile.mkdtemp(prefix='s03-listener-tls-current.', dir=output_dir))
    target = target.resolve() if target is not None else output / 'target'
    manifest = output / 'Cargo.toml'
    manifest.write_text(f'''[package]
name = "s03-listener-tls-current"
version = "0.1.0"
edition = "2024"
rust-version = "1.99.1"

[workspace]

[[bin]]
name = "s03-listener-tls-current"
path = "{RUST}"

[dependencies]
tdns-transport = {{ path = "{ROOT / 'crates/tdns-transport'}" }}
tokio = {{ version = "=1.54.1", features = ["net", "rt", "time"] }}
''')
    lock = output / 'Cargo.lock'
    shutil.copyfile(ROOT / 'Cargo.lock', lock)
    metadata = json.loads(run('cargo', f'+{TOOLCHAIN}', 'metadata', '--offline',
                              '--format-version=1', '--manifest-path', str(manifest)))
    require(any(item['name'] == 's03-listener-tls-current'
                for item in metadata['packages']),
            'listener TLS standalone package is absent from locked metadata')
    workspace_packages = {(item['name'], item['version'])
                          for item in tomllib.loads((ROOT / 'Cargo.lock').read_text())['package']}
    harness_packages = {(item['name'], item['version'])
                        for item in tomllib.loads(lock.read_text())['package']}
    require(harness_packages - workspace_packages <= {('s03-listener-tls-current', '0.1.0')}
            and ('s03-listener-tls-current', '0.1.0') in harness_packages,
            'listener TLS harness dependency lock differs from the workspace')
    toolchain = run('rustc', f'+{TOOLCHAIN}', '--version', '--verbose').splitlines()
    cargo_version = run('cargo', f'+{TOOLCHAIN}', '--version').strip()
    environment = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(target),
                       CARGO_INCREMENTAL='0', CARGO_PROFILE_RELEASE_DEBUG='0', CARGO_BUILD_JOBS='2')
    cargo_args = ['cargo', f'+{TOOLCHAIN}', 'build', '--offline', '--locked', '--release',
                  '--manifest-path', str(manifest), '--message-format=json']
    build_output = run(*cargo_args, env=environment, timeout=600)
    build_stream = output / 'build.jsonl'
    build_stream.write_text(build_output)
    artifacts = [json.loads(line) for line in build_output.splitlines() if line.startswith('{')]
    artifact, = [item for item in artifacts if item.get('reason') == 'compiler-artifact'
                 and item.get('executable') and item['target']['name'] == 's03-listener-tls-current']
    require(artifact['fresh'] is False, 'listener TLS harness reused a preceding binary')
    binary = Path(artifact['executable'])
    shutil.copy2(binary, output / 'binary')
    certificate, key = output / 'case.pem', output / 'case.key'
    run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-nodes', '-days', '1', '-subj', '/CN=s03-coverage.invalid',
        '-addext', 'subjectAltName=DNS:s03-coverage.invalid',
        '-addext', 'extendedKeyUsage=serverAuth', '-addext', 'basicConstraints=CA:FALSE',
        '-keyout', str(key), '-out', str(certificate))
    selected = condition_sites(SOURCE.read_text())
    handshake_line = handshake_start(SOURCE.read_text())
    llvm = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    repetitions = []
    for repetition in (1, 2):
        rows = []
        for case in CASES:
            stem = f'{case}-{repetition}'
            raw = output / f'{stem}.profraw'
            profile = output / f'{stem}.profdata'
            stdout, peer_verdict = observe(output / 'binary', case, certificate, key, raw)
            run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
            exported = run(llvm / 'llvm-cov', 'export', output / 'binary',
                           f'-instr-profile={profile}', SOURCE)
            export_path = output / f'{stem}.json'
            export_path.write_text(exported)
            decoded = json.loads(exported)
            rows.append(dict(case=f'S03-LISTENER-TLS-{case.upper()}',
                             application='pass', peer_verdict=peer_verdict, stdout=stdout,
                             stdout_sha256=hashlib.sha256(stdout.encode()).hexdigest(),
                             binary_sha256=sha(output / 'binary'), profile_sha256=sha(raw),
                             export_sha256=sha(export_path), sites=sites(decoded, selected),
                             handshake_branches=handshake_branches(decoded, handshake_line)))
        repetitions.append(rows)
    require(len({row['profile_sha256'] for rows in repetitions for row in rows}) == 10,
            'listener TLS profiles were reused')
    require([[row['sites'] for row in rows] for rows in repetitions][0]
            == [[row['sites'] for row in rows] for rows in repetitions][1],
            'listener TLS condition mappings differ across repetitions')
    require([[row['handshake_branches'] for row in rows] for rows in repetitions][0]
            == [[row['handshake_branches'] for row in rows] for rows in repetitions][1],
            'listener handshake branch observations differ across repetitions')
    record = dict(schema='technitiumdns-rs.s03-listener-tls-current.v1',
                  runtime_commit=commit, runtime_source=runtime, inputs_sha256=source_inputs,
                  crate_tree=objects(ROOT, commit)['crates'], source_sha256=sha(SOURCE),
                  harness_sha256=sha(RUST), collector_sha256=sha(COLLECTOR),
                  profile='nightly optimized release harness',
                  build=dict(compiler=toolchain, cargo=cargo_version, flags=FLAGS,
                             cargo_args=cargo_args, target='x86_64-unknown-linux-gnu',
                             profile='release', binary_sha256=sha(output / 'binary'),
                             build_log_sha256=sha(build_stream), lock_sha256=sha(lock),
                             manifest_sha256=sha(manifest), certificate_sha256=sha(certificate),
                             fresh_harness=True,
                             environment={key: environment[key] for key in (
                                 'CARGO_INCREMENTAL', 'CARGO_PROFILE_RELEASE_DEBUG', 'CARGO_BUILD_JOBS')}),
                  condition_sites=selected, handshake_start_line=handshake_line,
                  handshake_mapping_status=('mapped' if repetitions[0][0]['handshake_branches']
                                            else 'no branch record in LLVM condition export; coverage open'),
                  repetitions=repetitions,
                  pairs=[dict(site=SELECTOR_NAMES[0], cases=[repetitions[0][0]['case'],
                                                            repetitions[0][1]['case']]),
                         dict(site=SELECTOR_NAMES[1], cases=[repetitions[0][0]['case'],
                                                            repetitions[0][2]['case']]),
                         dict(site='S03-EARLY.handshake-deadline.C1',
                              cases=[repetitions[0][0]['case'], repetitions[0][4]['case']]),
                         dict(site='S03-EARLY.handshake-result.C1',
                              cases=[repetitions[0][0]['case'], repetitions[0][3]['case']])],
                  daemon_release_credit=False, accepted_pair_credit=0,
                  review_status='pending independent review')
    validate_runtime_source(runtime, ROOT, commit)
    (output / 'observations.json').write_text(json.dumps(record, indent=2) + '\n')
    print(output / 'observations.json')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target-dir', type=Path)
    parser.add_argument('--output-dir', type=Path, default=ROOT / '.reference')
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    if args.replay is not None:
        replay(args.replay.resolve())
    else:
        target = args.target_dir.resolve() if args.target_dir else None
        output_dir = args.output_dir.resolve()
        output_dir.mkdir(parents=True, exist_ok=True)
        capture(target, output_dir)


if __name__ == '__main__':
    main()
