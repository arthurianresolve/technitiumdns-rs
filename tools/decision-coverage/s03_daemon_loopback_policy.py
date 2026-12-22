#!/usr/bin/env python3
"""Measure the default-loopback client predicate using only local self-routes."""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / '.reference/s03-nightly-release.zwVtaX/target/release/tdnsd'
PIN = ROOT / 'evidence/s03/release-instrumentation-a7dd593.json'
SOURCE = ROOT / 'crates/tdnsd/src/dns.rs'
QUESTION = b'\x07example\x04test\x00' + bytes.fromhex('00010001')
QUERY = bytes.fromhex('530101000001000000000000') + QUESTION
ANSWER = (bytes.fromhex('530181800001000100000000') + QUESTION
          + bytes.fromhex('c00c000100010000003c0004c0000235'))
REFUSED = bytes.fromhex('530181050001000000000000') + QUESTION
SITES = {'clients': (694, 13), 'default_loopback': (697, 21),
         'peer_loopback': (697, 41)}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command):
    return subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True).stdout


def llvm_tools():
    root = Path(run('rustc', '+nightly-2026-11-09', '--print', 'sysroot').strip())
    return root / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'


def nonloopback_self_route():
    # UDP connect chooses a local source without sending a packet.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(('192.0.2.1', 9))
        address = probe.getsockname()[0]
    if ipaddress.ip_address(address).is_loopback:
        raise ValueError('local nonloopback source unavailable')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(('0.0.0.0', 0))
        receiver.settimeout(1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.bind((address, 0))
            sender.sendto(b'synthetic-self-route', (address, receiver.getsockname()[1]))
            packet, peer = receiver.recvfrom(1024)
    if packet != b'synthetic-self-route' or peer[0] != address:
        raise ValueError('nonloopback route left the local host')
    return address


def sites(raw, output, llvm):
    profile = output / f'{raw.stem}.profdata'
    run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
    export = run(llvm / 'llvm-cov', 'export', BINARY,
                 f'-instr-profile={profile}', SOURCE)
    report = json.loads(export)
    found = {name: [] for name in SITES}
    for data in report['data']:
        for function in data['functions']:
            if not function['count'] or 'dns5starts1_0' not in function['name']:
                continue
            for branch in function['branches']:
                if Path(function['filenames'][branch[6]]).resolve() != SOURCE:
                    continue
                for name, location in SITES.items():
                    if (branch[0], branch[1]) == location:
                        found[name].append((function, branch))
    result = {}
    for name, matches in found.items():
        if len(matches) != 1 or matches[0][0]['count'] != 1:
            raise ValueError(f'{name}: client-policy occurrence ambiguous')
        function, branch = matches[0]
        result[name] = {'compiled_occurrence': function['name'],
                        'function_count': function['count'],
                        'true_count': branch[4], 'false_count': branch[5]}
    return result, hashlib.sha256(export.encode()).hexdigest()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def observe(case, repetition, local_nonloopback, output, llvm):
    address = '127.0.0.1' if case == 'loopback' else local_nonloopback
    port = free_port()
    raw = output / f'{case}-{repetition}.profraw'
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
        upstream.bind(('127.0.0.1', 0))
        upstream.settimeout(4)
        requests = []
        failures = []

        def respond():
            try:
                packet, peer = upstream.recvfrom(1024)
                requests.append(packet)
                if packet != QUERY:
                    raise ValueError('synthetic upstream request differs')
                upstream.sendto(ANSWER, peer)
            except Exception as error:
                failures.append(str(error))

        worker = threading.Thread(target=respond) if case == 'loopback' else None
        if worker:
            worker.start()
        process = subprocess.Popen([str(BINARY), '--admin-listen', '127.0.0.1:0',
                                    '--dns-listen', f'0.0.0.0:{port}',
                                    '--upstream-udp', f'127.0.0.1:{upstream.getsockname()[1]}'],
                                   cwd=ROOT, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(0.7)
            if process.poll() is not None:
                raise ValueError('daemon exited before local query')
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind((address, 0))
                client.settimeout(4)
                client.sendto(QUERY, (address, port))
                response, peer = client.recvfrom(1024)
            if (response != (ANSWER if case == 'loopback' else REFUSED)
                    or peer != (address, port)):
                raise ValueError('local client response or reply source differs')
            if case != 'loopback':
                upstream.settimeout(0.4)
                try:
                    unexpected = upstream.recvfrom(1024)
                except socket.timeout:
                    unexpected = None
                if unexpected is not None:
                    raise ValueError('nonloopback client dispatched upstream work')
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
            try:
                stdout, stderr = process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise ValueError('daemon did not exit cleanly')
        if worker:
            worker.join(timeout=5)
            if worker.is_alive() or failures or len(requests) != 1:
                raise ValueError('synthetic upstream exchange differs')
        if process.returncode != 0 or stderr or not raw.is_file():
            raise ValueError('daemon exit or profile differs')
        mapped, export_sha = sites(raw, output, llvm)
        expected = {'clients': (0, 1), 'default_loopback': (1, 0),
                    'peer_loopback': ((1, 0) if case == 'loopback' else (0, 1))}
        if any((row['true_count'], row['false_count']) != expected[name]
               for name, row in mapped.items()):
            raise ValueError('client-policy condition outcomes differ')
        return {'case': 'S03-RECURSE-006' if case == 'loopback' else 'S03-RECURSE-007',
                'source_class': 'loopback' if case == 'loopback' else 'local nonloopback',
                'reply_source_matches_destination': peer == (address, port),
                'response_hex': response.hex(), 'upstream_request_count': len(requests),
                'upstream_request_sha256': hashlib.sha256(requests[0]).hexdigest() if requests else None,
                'exit_code': process.returncode, 'profile_sha256': sha(raw),
                'export_sha256': export_sha, 'sites': mapped}


def pair(trials):
    if len(trials) != 2 or len({row['profile_sha256'] for trial in trials for row in trial}) != 4:
        raise ValueError('two independent client-policy trials required')
    symbol = trials[0][0]['sites']['peer_loopback']['compiled_occurrence']
    for trial in trials:
        first, second = trial
        if ([(row['sites']['peer_loopback']['true_count'],
              row['sites']['peer_loopback']['false_count']) for row in trial]
            != [(1, 0), (0, 1)]
            or any(row['sites']['peer_loopback']['compiled_occurrence'] != symbol
                   or row['sites']['peer_loopback']['function_count'] != 1 for row in trial)
            or any((row['sites']['clients']['true_count'],
                    row['sites']['clients']['false_count']) != (0, 1)
                   or (row['sites']['default_loopback']['true_count'],
                       row['sites']['default_loopback']['false_count']) != (1, 0)
                   for row in trial)):
            raise ValueError('client loopback pair differs')
    return {'id': 'S03-RECURSE.client.loopback.C2',
            'cases': [row['case'] for row in trials[0]],
            'compiled_occurrence': symbol,
            'non_target_proof': 'clients.any false and default_loopback true in both; only locally sourced peer class changes',
            'rule': 'unique-cause-compatible/recursion-v1',
            'verdict': 'eligible daemon release condition pair; independent review pending'}


def collect(output):
    pin = json.loads(PIN.read_text())
    if (sha(BINARY) != pin['nightly_condition_mapper']['binary_sha256']
            or run('git', 'rev-parse', 'HEAD:crates').strip() != pin['crate_tree']):
        raise ValueError('pinned daemon identity differs')
    local_nonloopback = nonloopback_self_route()
    llvm = llvm_tools()
    trials = [[observe(case, repetition, local_nonloopback, output, llvm)
               for case in ('loopback', 'local_nonloopback')] for repetition in (1, 2)]
    return {'schema': 'technitiumdns-rs.s03-daemon-loopback-policy-pair.v1',
            'crate_tree': pin['crate_tree'], 'binary_sha256': sha(BINARY),
            'source_sha256': sha(SOURCE), 'collector_sha256': sha(Path(__file__)),
            'trials': trials, 'pair': pair(trials),
            'review_status': 'pending independent review'}


def replay(output):
    record = json.loads((output / 'observations.json').read_text())
    pin = json.loads(PIN.read_text())
    if (record['crate_tree'] != pin['crate_tree']
            or record['binary_sha256'] != sha(BINARY)
            or record['source_sha256'] != sha(SOURCE)
            or record['collector_sha256'] != sha(Path(__file__))):
        raise ValueError('client-policy replay identity differs')
    llvm = llvm_tools()
    for repetition, trial in enumerate(record['trials'], 1):
        for case, row in zip(('loopback', 'local_nonloopback'), trial, strict=True):
            raw = output / f'{case}-{repetition}.profraw'
            if sha(raw) != row['profile_sha256']:
                raise ValueError('client-policy raw profile differs')
            mapped, export_sha = sites(raw, output, llvm)
            if mapped != row['sites'] or export_sha != row['export_sha256']:
                raise ValueError('client-policy branch replay differs')
            if (bytes.fromhex(row['response_hex']) != (ANSWER if case == 'loopback' else REFUSED)
                    or row['reply_source_matches_destination'] is not True
                    or row['upstream_request_count'] != (1 if case == 'loopback' else 0)
                    or row['upstream_request_sha256'] != (
                        hashlib.sha256(QUERY).hexdigest() if case == 'loopback' else None)
                    or row['exit_code'] != 0):
                raise ValueError('client-policy application replay differs')
    if pair(record['trials']) != record['pair']:
        raise ValueError('client-policy pair replay differs')
    print(f'replayed four local-only client-policy profiles: {output}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    if args.replay:
        replay(args.replay.resolve())
        return
    output = Path(tempfile.mkdtemp(prefix='s03-daemon-loopback.', dir=ROOT / '.reference'))
    result = collect(output)
    (output / 'observations.json').write_text(json.dumps(result, indent=2) + '\n')
    replay(output)
    print(output / 'observations.json')


if __name__ == '__main__':
    main()
