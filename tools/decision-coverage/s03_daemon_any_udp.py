#!/usr/bin/env python3
"""Isolate UDP ANY routing in the pinned instrumented release daemon."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import threading
import time

import s03_daemon_loopback_policy as shared


ROOT = shared.ROOT
BINARY = shared.BINARY
PIN = shared.PIN
SOURCE = ROOT / 'crates/tdns-engine/src/lib.rs'
ANY_QUERY = shared.QUERY[:-4] + bytes.fromhex('00ff0001')
ANY_REPLY = bytes.fromhex('530183800001000000000000') + shared.QUESTION[:-4] + bytes.fromhex('00ff0001')
SITES = {'kind_any': (323, 16), 'any_udp_route': (375, 12)}


def branches(raw, output, llvm):
    profile = output / f'{raw.stem}.profdata'
    shared.run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
    export = shared.run(llvm / 'llvm-cov', 'export', BINARY,
                        f'-instr-profile={profile}', SOURCE)
    report = json.loads(export)
    found = {name: [] for name in SITES}
    for data in report['data']:
        for function in data['functions']:
            if not function['count'] or 'ConfiguredResolver' not in function['name'] or 'route0' not in function['name'] or 'tdnsd3dns' not in function['name']:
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
            raise ValueError(f'{name}: route occurrence ambiguous')
        function, branch = matches[0]
        mapped[name] = {'compiled_occurrence': function['name'],
                        'function_count': function['count'],
                        'true_count': branch[4], 'false_count': branch[5]}
    return mapped, hashlib.sha256(export.encode()).hexdigest()


def observe(kind, repetition, output, llvm):
    query = shared.QUERY if kind == 'A' else ANY_QUERY
    expected_reply = shared.ANSWER if kind == 'A' else ANY_REPLY
    raw = output / f'{kind}-{repetition}.profraw'
    port = shared.free_port()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
        upstream.bind(('127.0.0.1', 0))
        upstream.settimeout(4 if kind == 'A' else 0.4)
        requests = []
        failures = []

        def respond():
            try:
                packet, peer = upstream.recvfrom(1024)
                requests.append(packet)
                if packet != shared.QUERY:
                    raise ValueError('unexpected upstream question')
                upstream.sendto(shared.ANSWER, peer)
            except Exception as error:
                failures.append(str(error))

        worker = threading.Thread(target=respond) if kind == 'A' else None
        if worker:
            worker.start()
        process = subprocess.Popen([str(BINARY), '--admin-listen', '127.0.0.1:0',
                                    '--dns-listen', f'127.0.0.1:{port}',
                                    '--upstream-udp', f'127.0.0.1:{upstream.getsockname()[1]}'],
                                   cwd=ROOT, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(0.7)
            if process.poll() is not None:
                raise ValueError('daemon exited before query')
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(4)
                client.sendto(query, ('127.0.0.1', port))
                response, peer = client.recvfrom(2048)
            if response != expected_reply or peer != ('127.0.0.1', port):
                raise ValueError('UDP routing reply differs')
            if kind == 'ANY':
                try:
                    packet, _ = upstream.recvfrom(1024)
                except socket.timeout:
                    packet = None
                if packet is not None:
                    raise ValueError('ANY query dispatched upstream')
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
                raise ValueError('A upstream exchange differs')
        if process.returncode != 0 or stderr or not raw.is_file():
            raise ValueError('daemon exit or profile differs')
        mapped, export_sha = branches(raw, output, llvm)
        expected_counts = (0, 1) if kind == 'A' else (1, 0)
        if any((row['true_count'], row['false_count']) != expected_counts
               for row in mapped.values()):
            raise ValueError('UDP routing branch outcomes differ')
        return {'case': 'S03-UDP-ANY-001' if kind == 'A' else 'S03-UDP-ANY-002',
                'question_type': kind, 'transport': 'UDP', 'client_class': 'loopback',
                'response_hex': response.hex(), 'reply_source_matches_destination': True,
                'upstream_request_count': len(requests),
                'upstream_request_sha256': hashlib.sha256(requests[0]).hexdigest() if requests else None,
                'exit_code': process.returncode, 'profile_sha256': shared.sha(raw),
                'export_sha256': export_sha, 'sites': mapped}


def pairs(trials):
    if len(trials) != 2 or len({row['profile_sha256'] for trial in trials for row in trial}) != 4:
        raise ValueError('two independent UDP routing trials required')
    results = []
    for name, location in SITES.items():
        symbol = trials[0][0]['sites'][name]['compiled_occurrence']
        for trial in trials:
            if [(row['sites'][name]['true_count'], row['sites'][name]['false_count']) for row in trial] != [(0, 1), (1, 0)]:
                raise ValueError(f'{name}: pair counts differ')
            if any(row['sites'][name]['compiled_occurrence'] != symbol or row['sites'][name]['function_count'] != 1 for row in trial):
                raise ValueError(f'{name}: compiled occurrence differs')
        results.append({'id': f'S03-UDP.{name}.{location[0]}:{location[1]}',
                        'cases': ['S03-UDP-ANY-001', 'S03-UDP-ANY-002'],
                        'compiled_occurrence': symbol,
                        'non_target_proof': 'same UDP loopback peer, listener, RD, resolver and policy; only question type A versus ANY changes',
                        'rule': 'unique-cause-compatible/single-condition-v1',
                        'verdict': 'eligible daemon release condition pair; independent review pending'})
    return results


def replay(output):
    record = json.loads((output / 'observations.json').read_text())
    pin = json.loads(PIN.read_text())
    if (record['crate_tree'] != pin['crate_tree']
            or record['binary_sha256'] != shared.sha(BINARY)
            or record['source_sha256'] != shared.sha(SOURCE)
            or record['collector_sha256'] != shared.sha(Path(__file__))
            or record['shared_collector_sha256'] != shared.sha(Path(shared.__file__))):
        raise ValueError('UDP routing replay identity differs')
    llvm = shared.llvm_tools()
    for repetition, trial in enumerate(record['trials'], 1):
        for kind, row in zip(('A', 'ANY'), trial, strict=True):
            raw = output / f'{kind}-{repetition}.profraw'
            if shared.sha(raw) != row['profile_sha256']:
                raise ValueError('UDP routing profile differs')
            mapped, export_sha = branches(raw, output, llvm)
            if mapped != row['sites'] or export_sha != row['export_sha256']:
                raise ValueError('UDP routing branch replay differs')
            if (bytes.fromhex(row['response_hex']) != (shared.ANSWER if kind == 'A' else ANY_REPLY)
                    or row['upstream_request_count'] != (1 if kind == 'A' else 0)
                    or row['upstream_request_sha256'] != (
                        hashlib.sha256(shared.QUERY).hexdigest() if kind == 'A' else None)
                    or row['exit_code'] != 0):
                raise ValueError('UDP routing application replay differs')
    if pairs(record['trials']) != record['pairs']:
        raise ValueError('UDP routing pair replay differs')
    print(f'replayed four local-only UDP routing profiles: {output}')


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
    output = Path(tempfile.mkdtemp(prefix='s03-daemon-any.', dir=ROOT / '.reference'))
    llvm = shared.llvm_tools()
    trials = [[observe(kind, repetition, output, llvm) for kind in ('A', 'ANY')]
              for repetition in (1, 2)]
    record = {'schema': 'technitiumdns-rs.s03-daemon-any-udp-pairs.v1',
              'crate_tree': pin['crate_tree'], 'binary_sha256': shared.sha(BINARY),
              'source_sha256': shared.sha(SOURCE),
              'collector_sha256': shared.sha(Path(__file__)),
              'shared_collector_sha256': shared.sha(Path(shared.__file__)),
              'trials': trials, 'pairs': pairs(trials),
              'review_status': 'pending independent review'}
    (output / 'observations.json').write_text(json.dumps(record, separators=(',', ':')) + '\n')
    replay(output)
    print(output / 'observations.json')


if __name__ == '__main__':
    main()
