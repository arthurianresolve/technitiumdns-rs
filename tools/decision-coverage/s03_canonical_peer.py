#!/usr/bin/env python3
"""Measure and replay the S03 canonical-peer conditions in a release test binary."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import shutil
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'crates/tdns-transport/src/ingress.rs'
TOOLCHAIN = 'nightly-2026-11-09'
TESTS = {
    'ipv4': 'ingress::tests::s03_udp_dest_002_canonical_peer_preserves_ipv4',
    'native_ipv6': 'ingress::tests::s03_udp_dest_002_canonical_peer_preserves_native_ipv6',
    'mapped_ipv6': 'ingress::tests::s03_udp_dest_002_canonical_peer_unmaps_ipv4_mapped_ipv6',
}
CONDITIONS = {
    'ipv6': 'let SocketAddr::V6(v6) = address else {',
    'mapped': 'if let Some(ip) = v6.ip().to_ipv4_mapped() {',
}
QUERY = bytes.fromhex('530101000001000000000000') + b'\x07example\x04test\x00' + bytes.fromhex('00010001')
EXPECTED_REPLY = bytes.fromhex('53018105') + QUERY[4:]
DAEMON_CASES = {
    'ipv4': (socket.AF_INET, '0.0.0.0', socket.AF_INET, '127.0.0.1', '127.0.0.1'),
    'native_ipv6': (socket.AF_INET6, '[::]', socket.AF_INET6, '::1', '::1'),
    'mapped_ipv6': (socket.AF_INET6, '[::]', socket.AF_INET, '127.0.0.1', '127.0.0.1'),
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command, env=None):
    return subprocess.run(command, cwd=ROOT, env=env, text=True, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def source_line(text):
    matches = [number for number, line in enumerate(SOURCE.read_text().splitlines(), 1)
               if text in line]
    if len(matches) != 1:
        raise ValueError(f'expected one source condition {text!r}, found {len(matches)}')
    return matches[0]


def llvm_tools():
    sysroot = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    return sysroot / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'


def observe_site(binary, raw, label, llvm, output, *, invocations=1):
    profile = output / f'{label}.profdata'
    run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
    exported = run(llvm / 'llvm-cov', 'export', binary,
                   f'-instr-profile={profile}', SOURCE)
    report = json.loads(exported)['data'][0]
    function_rows = [fn for fn in report['functions']
                     if 'ingress14canonical_peer' in fn['name']
                     and Path(fn['filenames'][0]).resolve() == SOURCE]
    if len(function_rows) != 1:
        raise ValueError(f'{label}: canonical_peer occurrence is ambiguous')
    function = function_rows[0]
    if function['count'] != invocations:
        raise ValueError(f'{label}: canonical_peer invocation count differs')
    sites = {}
    for name, condition in CONDITIONS.items():
        line = source_line(condition)
        matches = [(index, branch) for index, branch in enumerate(function['branches'])
                   if branch[0] == line
                   and Path(function['filenames'][branch[6]]).resolve() == SOURCE]
        if len(matches) != 1:
            raise ValueError(f'{label}: {name} condition mapping is ambiguous')
        index, branch = matches[0]
        sites[name] = {
            'branch_index': index,
            'line': line,
            'column': branch[1],
            'true_count': branch[4],
            'false_count': branch[5],
        }
    return {
        'case': f'S03-UDP-DEST-CANONICAL-PEER-{label.upper()}',
        'test': TESTS.get(label),
        'application': 'pass' if label in TESTS else 'daemon response checked',
        'profile_sha256': sha(raw),
        'export_sha256': hashlib.sha256(exported.encode()).hexdigest(),
        'compiled_occurrence': function['name'],
        'function_count': function['count'],
        'sites': sites,
    }


def validate(observations):
    expected_cases = set(TESTS.values())
    if len(observations) != len(expected_cases) or {row['test'] for row in observations} != expected_cases:
        raise ValueError('test case identities or cardinality differ')
    rows = {row['test'].rsplit('::', 1)[-1]: row for row in observations}
    ipv4 = rows['s03_udp_dest_002_canonical_peer_preserves_ipv4']
    native = rows['s03_udp_dest_002_canonical_peer_preserves_native_ipv6']
    mapped = rows['s03_udp_dest_002_canonical_peer_unmaps_ipv4_mapped_ipv6']
    if len({row['profile_sha256'] for row in observations}) != 3:
        raise ValueError('case profiles are not independent')
    if len({row['compiled_occurrence'] for row in observations}) != 1:
        raise ValueError('cases do not map to the same compiled occurrence')
    if ([(row['sites']['ipv6']['true_count'], row['sites']['ipv6']['false_count'])
         for row in (ipv4, native, mapped)] != [(0, 1), (1, 0), (1, 0)]):
        raise ValueError('IPv6-family outcomes differ')
    if ([(row['sites']['mapped']['true_count'], row['sites']['mapped']['false_count'])
         for row in (ipv4, native, mapped)] != [(0, 0), (0, 1), (1, 0)]):
        raise ValueError('mapped-address outcomes or skip differ')
    return [
        {'site': 'S03-UDP-DEST-CANONICAL-PEER-IPV6',
         'cases': [ipv4['case'], native['case']],
         'compiled_occurrence': ipv4['compiled_occurrence'],
         'verdict': 'release-profile condition pair candidate; independent review pending'},
        {'site': 'S03-UDP-DEST-CANONICAL-PEER-MAPPED',
         'cases': [native['case'], mapped['case']],
         'compiled_occurrence': native['compiled_occurrence'],
         'verdict': 'release-profile condition pair candidate; independent review pending'},
    ]


def build_artifact(build, name, kind):
    artifacts = []
    for line in build.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        target = row.get('target', {})
        if (row.get('reason') == 'compiler-artifact' and target.get('name') == name
                and kind in target.get('kind', []) and row.get('executable')):
            artifacts.append(Path(row['executable']))
    if len(artifacts) != 1:
        raise ValueError(f'{name}: instrumented executable is ambiguous')
    return artifacts[0]


def observe_daemon(binary, label, output, llvm):
    listener_family, listen_address, client_family, destination, response_source = DAEMON_CASES[label]
    raw = output / f'daemon-{label}.profraw'
    stdout_path = output / f'daemon-{label}.stdout'
    stderr_path = output / f'daemon-{label}.stderr'
    with stdout_path.open('w') as stdout, stderr_path.open('w') as stderr:
        daemon = subprocess.Popen(
            [str(binary), '--admin-listen', '127.0.0.1:0', '--dns-listen',
             f'{listen_address}:0'], cwd=ROOT,
            env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)), stdout=stdout, stderr=stderr)
        try:
            deadline = time.monotonic() + 3
            port = None
            while time.monotonic() < deadline:
                if daemon.poll() is not None:
                    raise ValueError(f'{label}: daemon exited before the query')
                for line in stdout_path.read_text().splitlines():
                    if line.startswith('DNS listening on '):
                        endpoint = line.removeprefix('DNS listening on ')
                        if not endpoint.startswith(f'{listen_address}:'):
                            raise ValueError(f'{label}: daemon bound an unexpected address')
                        port = int(endpoint.rsplit(':', 1)[1])
                        break
                if port is not None:
                    break
                time.sleep(0.01)
            if port is None or not 1 <= port <= 65535:
                raise ValueError(f'{label}: daemon did not report its bound port')
            with socket.socket(client_family, socket.SOCK_DGRAM) as client:
                client.settimeout(3)
                address = ((destination, port, 0, 0) if client_family == socket.AF_INET6
                           else (destination, port))
                client.sendto(QUERY, address)
                reply, peer = client.recvfrom(512)
        finally:
            if daemon.poll() is None:
                daemon.send_signal(signal.SIGTERM)
            try:
                daemon.wait(timeout=10)
            except subprocess.TimeoutExpired as error:
                daemon.kill()
                daemon.wait()
                raise ValueError(f'{label}: daemon did not exit cleanly') from error
    observed_peer = peer[0].split('%', 1)[0]
    if (daemon.returncode != 0 or not raw.is_file()
            or reply != EXPECTED_REPLY or observed_peer != response_source or peer[1] != port):
        raise ValueError(f'{label}: DNS response, source identity or profile differs')
    sites = observe_site(binary, raw, f'daemon-{label}', llvm, output, invocations=2)
    return {
        'case': f'S03-UDP-DEST-CANONICAL-PEER-DAEMON-{label.upper()}',
        'application': 'REFUSED with matching transaction ID and question',
        'request': QUERY.hex(),
        'response': reply.hex(),
        'response_source_ip': observed_peer,
        'response_source_port_matches_listener': peer[1] == port,
        'listener_family': 'ipv6' if listener_family == socket.AF_INET6 else 'ipv4',
        'client_family': 'ipv6' if client_family == socket.AF_INET6 else 'ipv4',
        'profile_sha256': sha(raw),
        'export_sha256': sites['export_sha256'],
        'compiled_occurrence': sites['compiled_occurrence'],
        'function_count': sites['function_count'],
        'sites': sites['sites'],
    }


def validate_daemon(observations):
    expected_cases = {f'S03-UDP-DEST-CANONICAL-PEER-DAEMON-{label.upper()}'
                      for label in DAEMON_CASES}
    if len(observations) != len(expected_cases) or {row['case'] for row in observations} != expected_cases:
        raise ValueError('daemon case identities or cardinality differ')
    rows = {row['case']: row for row in observations}
    ipv4 = rows['S03-UDP-DEST-CANONICAL-PEER-DAEMON-IPV4']
    native = rows['S03-UDP-DEST-CANONICAL-PEER-DAEMON-NATIVE_IPV6']
    mapped = rows['S03-UDP-DEST-CANONICAL-PEER-DAEMON-MAPPED_IPV6']
    if len({row['profile_sha256'] for row in observations}) != 3:
        raise ValueError('daemon case profiles are not independent')
    if len({row['compiled_occurrence'] for row in observations}) != 1:
        raise ValueError('daemon cases do not map to the same compiled occurrence')
    if any(row['function_count'] != 2 for row in observations):
        raise ValueError('expected peer and listener canonicalization calls')
    expected = (
        [(0, 2), (2, 0), (2, 0)],
        [(0, 0), (0, 2), (2, 0)],
    )
    ordered = [ipv4, native, mapped]
    for name, vector in zip(('ipv6', 'mapped'), expected, strict=True):
        if [(row['sites'][name]['true_count'], row['sites'][name]['false_count'])
                for row in ordered] != vector:
            raise ValueError(f'daemon {name} condition outcomes differ')
    occurrence = ipv4['compiled_occurrence']
    return [
        {'site': 'S03-UDP-DEST-CANONICAL-PEER-IPV6',
         'cases': [ipv4['case'], native['case']],
         'compiled_occurrence': occurrence,
         'invocations_per_case': ['kernel peer', 'listener destination'],
         'verdict': 'current default-feature daemon release pair candidate; independent review pending'},
        {'site': 'S03-UDP-DEST-CANONICAL-PEER-MAPPED',
         'cases': [native['case'], mapped['case']],
         'compiled_occurrence': occurrence,
         'invocations_per_case': ['kernel peer', 'listener destination'],
         'verdict': 'current default-feature daemon release pair candidate; independent review pending'},
    ]


def replay(output, record_path=None):
    local_record = json.loads((output / 'observations.json').read_text())
    record = json.loads(record_path.read_text()) if record_path else local_record
    if record != local_record:
        raise ValueError('external normalized record differs from captured record')
    if (record.get('schema') != 'technitiumdns-rs.s03-canonical-peer-condition-pairs.v2'
            or record.get('scope') != 'S03-UDP-DEST'
            or record.get('profile') != 'optimized release test binary; instrumented condition counters'
            or record.get('daemon_profile') != 'default-feature optimized release tdnsd; instrumented condition counters'
            or record.get('daemon_release_credit') is not False
            or record.get('review_status') != 'independent review pending'):
        raise ValueError('record schema, scope or review status differs')
    if (record['source_sha256'] != sha(SOURCE)
            or record['collector_sha256'] != sha(Path(__file__))
            or record['lock_sha256'] != sha(ROOT / 'Cargo.lock')):
        raise ValueError('source, collector or lockfile differs')
    try:
        base_tree = run('git', 'rev-parse', f"{record['candidate_commit']}:crates").strip()
    except subprocess.CalledProcessError as error:
        raise ValueError('candidate base commit is unavailable') from error
    if base_tree != record['crate_tree']:
        raise ValueError('candidate base crate tree differs')
    if record['toolchain'] != run('rustc', f'+{TOOLCHAIN}', '--version', '--verbose').strip():
        raise ValueError('instrumentation toolchain differs')
    binary = output / 'measured-binary'
    if sha(binary) != record['binary_sha256']:
        raise ValueError('measured binary differs')
    daemon_binary = output / 'measured-daemon'
    if sha(daemon_binary) != record['daemon_binary_sha256']:
        raise ValueError('measured daemon binary differs')
    observations = []
    llvm = llvm_tools()
    for label, test in TESTS.items():
        raw = output / f'{label}.profraw'
        stdout = output / f'{label}.stdout'
        if sha(stdout) != record['stdout_sha256'][label]:
            raise ValueError(f'{label}: test output differs')
        result = stdout.read_text()
        if (f'test {test} ... ok' not in result
                or '1 passed; 0 failed' not in result):
            raise ValueError(f'{label}: isolated regression did not pass')
        observations.append(observe_site(binary, raw, label, llvm, output))
    pairs = validate(observations)
    if observations != record['observations'] or pairs != record['pairs']:
        raise ValueError('reconstructed condition observations or pairs differ')
    daemon_observations = []
    expected_daemon_cases = {f'S03-UDP-DEST-CANONICAL-PEER-DAEMON-{label.upper()}'
                             for label in DAEMON_CASES}
    if (len(record['daemon_observations']) != len(expected_daemon_cases)
            or {row['case'] for row in record['daemon_observations']} != expected_daemon_cases):
        raise ValueError('recorded daemon case identities or cardinality differ')
    saved_by_case = {row['case']: row for row in record['daemon_observations']}
    for label in DAEMON_CASES:
        saved = saved_by_case[f'S03-UDP-DEST-CANONICAL-PEER-DAEMON-{label.upper()}']
        raw = output / f'daemon-{label}.profraw'
        sites = observe_site(daemon_binary, raw, f'daemon-{label}', llvm, output,
                             invocations=2)
        expected_listener = 'ipv6' if DAEMON_CASES[label][0] == socket.AF_INET6 else 'ipv4'
        expected_client = 'ipv6' if DAEMON_CASES[label][2] == socket.AF_INET6 else 'ipv4'
        response = bytes.fromhex(saved['response'])
        if (saved['request'] != QUERY.hex() or response != EXPECTED_REPLY
                or saved['application'] != 'REFUSED with matching transaction ID and question'
                or saved['response_source_ip'] != DAEMON_CASES[label][4]
                or saved['response_source_port_matches_listener'] is not True
                or saved['listener_family'] != expected_listener
                or saved['client_family'] != expected_client
                or saved['profile_sha256'] != sites['profile_sha256']
                or saved['export_sha256'] != sites['export_sha256']
                or saved['compiled_occurrence'] != sites['compiled_occurrence']
                or saved['function_count'] != 2 or saved['sites'] != sites['sites']):
            raise ValueError(f'{label}: daemon observation or compiled mapping differs')
        daemon_observations.append(saved)
    daemon_pairs = validate_daemon(daemon_observations)
    if daemon_pairs != record['daemon_pairs']:
        raise ValueError('reconstructed daemon pairs differ')
    print(json.dumps({'replay': str(output), 'test_pairs': pairs,
                      'daemon_pairs': daemon_pairs}, indent=2))


def capture(output, target, record_output=None):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL='0',
               CARGO_PROFILE_RELEASE_DEBUG='0',
               RUSTFLAGS='-C instrument-coverage -Z coverage-options=condition')
    build = run('cargo', f'+{TOOLCHAIN}', 'test', '--locked', '--release',
                '-p', 'tdns-transport', '--lib',
                's03_udp_dest_002_canonical_peer', '--no-run',
                '--message-format=json', env=env)
    binaries = []
    for line in build.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (row.get('reason') == 'compiler-artifact'
                and row.get('target', {}).get('name') == 'tdns_transport'
                and row.get('target', {}).get('test') is True
                and row.get('executable')):
            binaries.append(Path(row['executable']))
    if len(binaries) != 1:
        raise ValueError('instrumented transport test executable is ambiguous')
    binary = output / 'measured-binary'
    shutil.copy2(binaries[0], binary)
    llvm = llvm_tools()
    stdout_hashes = {}
    observations = []
    for label, test in TESTS.items():
        raw = output / f'{label}.profraw'
        result = subprocess.run([binary, test, '--exact', '--nocapture'], cwd=ROOT,
                                env=dict(env, LLVM_PROFILE_FILE=str(raw)), text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (output / f'{label}.stdout').write_text(result.stdout)
        if result.returncode or '1 passed; 0 failed' not in result.stdout:
            raise ValueError(f'{label}: isolated regression failed:\n{result.stdout}')
        stdout_hashes[label] = sha(output / f'{label}.stdout')
        observations.append(observe_site(binary, raw, label, llvm, output))
    pairs = validate(observations)
    daemon_build = run('cargo', f'+{TOOLCHAIN}', 'build', '--locked', '--release',
                       '-p', 'tdnsd', '--bin', 'tdnsd', '--message-format=json', env=env)
    daemon_binary = output / 'measured-daemon'
    shutil.copy2(build_artifact(daemon_build, 'tdnsd', 'bin'), daemon_binary)
    daemon_observations = [observe_daemon(daemon_binary, label, output, llvm)
                           for label in DAEMON_CASES]
    daemon_pairs = validate_daemon(daemon_observations)
    record = {
        'schema': 'technitiumdns-rs.s03-canonical-peer-condition-pairs.v2',
        'scope': 'S03-UDP-DEST',
        'candidate_commit': run('git', 'rev-parse', 'HEAD').strip(),
        'crate_tree': run('git', 'rev-parse', 'HEAD:crates').strip(),
        'source_sha256': sha(SOURCE),
        'collector_sha256': sha(Path(__file__)),
        'lock_sha256': sha(ROOT / 'Cargo.lock'),
        'binary_sha256': sha(binary),
        'daemon_binary_sha256': sha(daemon_binary),
        'profile': 'optimized release test binary; instrumented condition counters',
        'daemon_profile': 'default-feature optimized release tdnsd; instrumented condition counters',
        'toolchain': run('rustc', f'+{TOOLCHAIN}', '--version', '--verbose').strip(),
        'stdout_sha256': stdout_hashes,
        'observations': observations,
        'pairs': pairs,
        'daemon_observations': daemon_observations,
        'daemon_pairs': daemon_pairs,
        'daemon_release_credit': False,
        'review_status': 'independent review pending',
    }
    encoded = json.dumps(record, indent=2) + '\n'
    (output / 'observations.json').write_text(encoded)
    if record_output:
        record_output.parent.mkdir(parents=True, exist_ok=True)
        record_output.write_text(encoded)
    print(json.dumps({'output': str(output), 'pairs': pairs}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--target-dir', type=Path)
    parser.add_argument('--record', type=Path,
                        help='compare replay with a committed normalized evidence record')
    parser.add_argument('--record-output', type=Path,
                        help='copy the normalized capture to this evidence path')
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    if args.replay:
        replay(args.replay.resolve(), args.record.resolve() if args.record else None)
        return
    (ROOT / '.reference').mkdir(exist_ok=True)
    output = args.output.resolve() if args.output else Path(tempfile.mkdtemp(
        prefix='s03-canonical-peer.', dir=ROOT / '.reference'))
    target = args.target_dir.resolve() if args.target_dir else output / 'target'
    output.mkdir(parents=True, exist_ok=True)
    capture(output, target, args.record_output.resolve() if args.record_output else None)
    replay(output)


if __name__ == '__main__':
    main()
