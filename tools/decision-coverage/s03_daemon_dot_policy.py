#!/usr/bin/env python3
"""Measure DoT version policy and handshake admission in the release daemon."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time

import s03_daemon_loopback_policy as shared


ROOT = shared.ROOT
BINARY = shared.BINARY
PIN = shared.PIN
SOURCE = ROOT / 'crates/tdns-transport/src/tls.rs'
CASES = ('default', 'required', 'bad_client')
SITES = {'quic': (77, 33), 'policy': (77, 41), 'handshake': (117, 24)}


def branches(raw, output, llvm):
    profile = output / f'{raw.stem}.profdata'
    shared.run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
    export = shared.run(llvm / 'llvm-cov', 'export', BINARY,
                        f'-instr-profile={profile}', SOURCE)
    found = {name: [] for name in SITES}
    for data in json.loads(export)['data']:
        for function in data['functions']:
            if not function['count'] or 'tdns_transport' not in function['name']:
                continue
            for branch in function['branches']:
                if Path(function['filenames'][branch[6]]).resolve() != SOURCE:
                    continue
                for name, location in SITES.items():
                    if (branch[0], branch[1]) == location:
                        found[name].append((function, branch))
    mapped = {}
    for name, matches in found.items():
        if len(matches) != 1 or matches[0][0]['count'] != 1:
            raise ValueError(f'{name}: DoT occurrence ambiguous')
        function, branch = matches[0]
        mapped[name] = {'compiled_occurrence': function['name'],
                        'function_count': function['count'],
                        'true_count': branch[4], 'false_count': branch[5]}
    return mapped, hashlib.sha256(export.encode()).hexdigest()


def client(port, case):
    if case == 'bad_client':
        with socket.create_connection(('127.0.0.1', port), timeout=2) as tcp:
            tcp.sendall(b'not TLS')
        time.sleep(0.3)
        return 'rejected malformed client', None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(['dot'])
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=2) as tcp:
            tcp.settimeout(4)
            with context.wrap_socket(tcp, server_hostname='s03-coverage.invalid') as secure:
                if secure.version() != 'TLSv1.2' or secure.selected_alpn_protocol() != 'dot':
                    raise ValueError('DoT TLS version or ALPN differs')
                if case != 'default':
                    raise ValueError('required hybrid accepted TLS 1.2')
                secure.sendall(len(shared.QUERY).to_bytes(2, 'big') + shared.QUERY)
                size = int.from_bytes(secure.recv(2), 'big')
                response = bytearray()
                while len(response) < size:
                    chunk = secure.recv(size - len(response))
                    if not chunk:
                        raise ValueError('DoT response ended early')
                    response.extend(chunk)
                if bytes(response) != shared.ANSWER:
                    raise ValueError('DoT answer differs')
                return 'accepted TLSv1.2 dot', bytes(response).hex()
    except ssl.SSLError:
        if case != 'required':
            raise
        return 'rejected TLSv1.2', None


def observe(case, repetition, cert, key, output, llvm):
    raw = output / f'{case}-{repetition}.profraw'
    port = shared.free_port()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
        upstream.bind(('127.0.0.1', 0))
        upstream.settimeout(4 if case == 'default' else 0.4)
        requests = []
        failures = []

        def respond():
            try:
                packet, peer = upstream.recvfrom(1024)
                requests.append(packet)
                if packet != shared.QUERY:
                    raise ValueError('DoT upstream query differs')
                upstream.sendto(shared.ANSWER, peer)
            except Exception as error:
                failures.append(str(error))

        worker = threading.Thread(target=respond) if case == 'default' else None
        if worker:
            worker.start()
        command = [str(BINARY), '--admin-listen', '127.0.0.1:0',
                   '--dot-listen', f'127.0.0.1:{port}', '--tls-cert', str(cert),
                   '--tls-key', str(key), '--upstream-udp',
                   f'127.0.0.1:{upstream.getsockname()[1]}']
        if case == 'required':
            command.append('--tls-require-hybrid')
        process = subprocess.Popen(command, cwd=ROOT,
                                   env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(0.7)
            if process.poll() is not None:
                raise ValueError('DoT daemon exited before client')
            verdict, response = client(port, case)
            if case != 'default':
                try:
                    packet, _ = upstream.recvfrom(1024)
                except socket.timeout:
                    packet = None
                if packet is not None:
                    raise ValueError('rejected DoT client dispatched upstream')
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
            try:
                stdout, stderr = process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise ValueError('DoT daemon did not exit cleanly')
        if worker:
            worker.join(timeout=5)
            if worker.is_alive() or failures or len(requests) != 1:
                raise ValueError('DoT upstream exchange differs')
        if process.returncode != 0 or stderr or not raw.is_file():
            raise ValueError('DoT daemon exit or profile differs')
        expected_verdict = {'default': 'accepted TLSv1.2 dot',
                            'required': 'rejected TLSv1.2',
                            'bad_client': 'rejected malformed client'}[case]
        if verdict != expected_verdict:
            raise ValueError('DoT peer verdict differs')
        mapped, export_sha = branches(raw, output, llvm)
        expected = {'quic': (0, 1),
                    'policy': (1, 0) if case == 'required' else (0, 1),
                    'handshake': (1, 0) if case == 'default' else (0, 1)}
        if any((row['true_count'], row['false_count']) != expected[name]
               for name, row in mapped.items()):
            raise ValueError('DoT branch outcomes differ')
        return {'case': f'S03-DAEMON-DOT-{case.upper()}',
                'policy': 'required hybrid' if case == 'required' else 'default',
                'peer': 'malformed' if case == 'bad_client' else 'TLSv1.2 dot',
                'verdict': verdict, 'response_hex': response,
                'upstream_request_count': len(requests),
                'upstream_request_sha256': hashlib.sha256(requests[0]).hexdigest() if requests else None,
                'exit_code': process.returncode, 'profile_sha256': shared.sha(raw),
                'export_sha256': export_sha, 'sites': mapped}


def pairs(trials):
    if len(trials) != 2 or len({row['profile_sha256'] for trial in trials for row in trial}) != 6:
        raise ValueError('two independent DoT trials required')
    result = []
    for name, indices, scope, proof in (
            ('policy', (0, 1), 'S03-TLS-POLICY', 'same TLSv1.2 peer and DoT route; only required-hybrid policy changes'),
            ('handshake', (0, 2), 'S03-EARLY', 'same default policy and DoT route; only client handshake validity changes')):
        symbol = trials[0][0]['sites'][name]['compiled_occurrence']
        for trial in trials:
            first, second = (trial[index] for index in indices)
            if (first['sites'][name]['true_count'], first['sites'][name]['false_count']) != ((0, 1) if name == 'policy' else (1, 0)):
                raise ValueError(f'{name}: first branch differs')
            if (second['sites'][name]['true_count'], second['sites'][name]['false_count']) != ((1, 0) if name == 'policy' else (0, 1)):
                raise ValueError(f'{name}: second branch differs')
            if first['sites'][name]['compiled_occurrence'] != second['sites'][name]['compiled_occurrence'] or first['sites'][name]['compiled_occurrence'] != symbol:
                raise ValueError(f'{name}: occurrence differs')
        result.append({'id': f'{scope}.dot.{name}',
                       'cases': [trials[0][index]['case'] for index in indices],
                       'compiled_occurrence': symbol, 'non_target_proof': proof,
                       'rule': 'unique-cause-compatible/single-condition-v1',
                       'verdict': 'eligible daemon release condition pair; independent review pending'})
    return result


def replay(output):
    record = json.loads((output / 'observations.json').read_text())
    pin = json.loads(PIN.read_text())
    if (record['crate_tree'] != pin['crate_tree']
            or record['binary_sha256'] != shared.sha(BINARY)
            or record['source_sha256'] != shared.sha(SOURCE)
            or record['collector_sha256'] != shared.sha(Path(__file__))
            or record['shared_collector_sha256'] != shared.sha(Path(shared.__file__))):
        raise ValueError('DoT replay identity differs')
    llvm = shared.llvm_tools()
    for repetition, trial in enumerate(record['trials'], 1):
        for case, row in zip(CASES, trial, strict=True):
            raw = output / f'{case}-{repetition}.profraw'
            if shared.sha(raw) != row['profile_sha256']:
                raise ValueError('DoT profile differs')
            mapped, export_sha = branches(raw, output, llvm)
            if mapped != row['sites'] or export_sha != row['export_sha256']:
                raise ValueError('DoT branch replay differs')
    if pairs(record['trials']) != record['pairs']:
        raise ValueError('DoT pair replay differs')
    print(f'replayed six local-only DoT profiles: {output}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    if args.replay:
        replay(args.replay.resolve())
        return
    pin = json.loads(PIN.read_text())
    if (shared.sha(BINARY) != pin['nightly_condition_mapper']['binary_sha256']
            or shared.run('git', 'rev-parse', 'HEAD:crates').strip() != pin['crate_tree']):
        raise ValueError('pinned daemon identity differs')
    output = Path(tempfile.mkdtemp(prefix='s03-daemon-dot.', dir=ROOT / '.reference'))
    cert, key = output / 'case.pem', output / 'case.key'
    shared.run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
               'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
               '-subj', '/CN=s03-coverage.invalid',
               '-addext', 'subjectAltName=DNS:s03-coverage.invalid',
               '-addext', 'extendedKeyUsage=serverAuth',
               '-addext', 'basicConstraints=CA:FALSE',
               '-keyout', str(key), '-out', str(cert))
    llvm = shared.llvm_tools()
    trials = [[observe(case, repetition, cert, key, output, llvm) for case in CASES]
              for repetition in (1, 2)]
    record = {'schema': 'technitiumdns-rs.s03-daemon-dot-policy-pairs.v1',
              'crate_tree': pin['crate_tree'], 'binary_sha256': shared.sha(BINARY),
              'source_sha256': shared.sha(SOURCE),
              'collector_sha256': shared.sha(Path(__file__)),
              'shared_collector_sha256': shared.sha(Path(shared.__file__)),
              'certificate_sha256': shared.sha(cert),
              'trials': trials, 'pairs': pairs(trials),
              'review_status': 'pending independent review'}
    (output / 'observations.json').write_text(json.dumps(record, separators=(',', ':')) + '\n')
    replay(output)
    print(output / 'observations.json')


if __name__ == '__main__':
    main()
