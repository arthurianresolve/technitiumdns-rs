#!/usr/bin/env python3
"""Measure the RD condition in the pinned tdnsd recursion guard."""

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


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'crates/tdns-engine/src/lib.rs'
PIN = ROOT / 'evidence/s03/release-instrumentation-a7dd593.json'
BINARY = ROOT / '.reference/s03-nightly-release.zwVtaX/target/release/tdnsd'
QUESTION = b'\x07example\x04test\x00' + bytes.fromhex('00010001')
Q_ON = bytes.fromhex('530101000001000000000000') + QUESTION
Q_OFF = bytes.fromhex('530100000001000000000000') + QUESTION
A_RECORD = bytes.fromhex('c00c000100010000003c0004c0000235')
REPLY_ON = bytes.fromhex('530181800001000100000000') + QUESTION + A_RECORD
REPLY_OFF = bytes.fromhex('530180850001000000000000') + QUESTION
REPLY_DENIED = bytes.fromhex('530181050001000000000000') + QUESTION
SITES = {'rd': (372, 12), 'permission': (372, 42)}
CASES = ('rd_on', 'rd_off', 'allowed', 'denied')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*args):
    return subprocess.run(args, cwd=ROOT, check=True, capture_output=True, text=True).stdout


def llvm_tools():
    sysroot = Path(run('rustc', '+nightly-2026-11-09', '--print', 'sysroot').strip())
    return sysroot / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def sites(raw, output, llvm):
    profile = output / (raw.stem + '.profdata')
    run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
    export = run(llvm / 'llvm-cov', 'export', BINARY, f'-instr-profile={profile}', SOURCE)
    report = json.loads(export)
    found = {name: [] for name in SITES}
    for data in report['data']:
        for fn in data['functions']:
            if '5route' not in fn['name'] or 'ConfiguredResolver' not in fn['name']:
                continue
            for item in fn['branches']:
                for name, location in SITES.items():
                    if ((item[0], item[1]) == location and fn['count']
                            and Path(fn['filenames'][item[6]]).resolve() == SOURCE):
                        found[name].append((fn, item))
    result = {}
    for name, matches in found.items():
        if len(matches) != 1 or matches[0][0]['count'] != 1:
            raise ValueError(f'{name}: compiled recursion occurrence ambiguous')
        fn, item = matches[0]
        result[name] = {'compiled_occurrence': fn['name'],
                        'line': item[0], 'column': item[1],
                        'function_count': fn['count'],
                        'true_count': item[4], 'false_count': item[5]}
    return result, hashlib.sha256(export.encode()).hexdigest()


def observe(case, repetition, output, llvm):
    port = free_port()
    raw = output / f'{case}-{repetition}.profraw'
    policy = None
    if case in ('allowed', 'denied'):
        policy = output / f'{case}-{repetition}.json'
        policy.write_text(json.dumps({
            'cache_directory': str(output / f'cache-policy-{repetition}'),
            'clients': ['127.0.0.1/32'] if case == 'allowed' else [],
            'advanced': {'groups': [{'name': 'empty'}]},
        }))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
        upstream.bind(('127.0.0.1', 0))
        upstream.settimeout(4)
        requests = []
        failures = []

        def respond():
            try:
                request, peer = upstream.recvfrom(1024)
                requests.append(request)
                if request != Q_ON:
                    raise ValueError('synthetic upstream request differs')
                upstream.sendto(REPLY_ON, peer)
            except Exception as error:
                failures.append(str(error))

        worker = threading.Thread(target=respond) if case in ('rd_on', 'allowed') else None
        if worker:
            worker.start()
        with (output / f'{case}-{repetition}.stdout').open('w') as stdout, (output / f'{case}-{repetition}.stderr').open('w') as stderr:
            command = [str(BINARY), '--admin-listen', '127.0.0.1:0',
                       '--dns-listen', f'127.0.0.1:{port}',
                       '--upstream-udp', f'127.0.0.1:{upstream.getsockname()[1]}']
            if policy:
                command.extend(('--blocking-config', str(policy)))
            daemon = subprocess.Popen(command,
                                      cwd=ROOT, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                                      stdout=stdout, stderr=stderr)
            try:
                time.sleep(0.7)
                if daemon.poll() is not None:
                    raise ValueError('daemon exited before recursion query')
                query = Q_OFF if case == 'rd_off' else Q_ON
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(5)
                    client.sendto(query, ('127.0.0.1', port))
                    reply, peer = client.recvfrom(1024)
                expected_reply = (REPLY_OFF if case == 'rd_off' else
                                  REPLY_DENIED if case == 'denied' else REPLY_ON)
                if reply != expected_reply or peer != ('127.0.0.1', port):
                    raise ValueError('daemon recursion response differs')
                if case in ('rd_off', 'denied'):
                    upstream.settimeout(0.4)
                    try:
                        unexpected = upstream.recvfrom(1024)
                    except socket.timeout:
                        unexpected = None
                    if unexpected is not None:
                        raise ValueError('refused recursion dispatched upstream work')
            finally:
                if daemon.poll() is None:
                    daemon.send_signal(signal.SIGTERM)
                try:
                    daemon.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait()
                    raise ValueError('daemon did not exit cleanly')
        if worker:
            worker.join(timeout=5)
            if worker.is_alive() or failures or len(requests) != 1:
                raise ValueError('synthetic upstream exchange differs')
        if daemon.returncode != 0 or not raw.is_file():
            raise ValueError('daemon exit or profile differs')
        mapped, export_sha = sites(raw, output, llvm)
        expected = {'rd': (1, 0) if case == 'rd_off' else (0, 1),
                    'permission': ((0, 0) if case == 'rd_off' else
                                   (1, 0) if case == 'denied' else (0, 1))}
        if any((row['true_count'], row['false_count']) != expected[name]
               for name, row in mapped.items()):
            raise ValueError('recursion guard outcome differs')
        return {'case': {'rd_on': 'S03-RECURSE-001', 'rd_off': 'S03-RECURSE-002',
                         'allowed': 'S03-RECURSE-001', 'denied': 'S03-RECURSE-003'}[case],
                'variant': case, 'policy_clients': (
                    None if policy is None else ['127.0.0.1/32'] if case == 'allowed' else []),
                'reply_hex': reply.hex(), 'reply_source_ip': peer[0],
                'reply_source_port_matches_listener': peer[1] == port,
                'upstream_request_count': len(requests),
                'upstream_request_sha256': hashlib.sha256(requests[0]).hexdigest() if requests else None,
                'exit_code': daemon.returncode, 'binary_sha256': sha(BINARY),
                'profile_sha256': sha(raw), 'export_sha256': export_sha,
                'sites': mapped}


def pairs(trials):
    if len(trials) != 2 or any(len(trial) != len(CASES) for trial in trials):
        raise ValueError('two independent recursion trials required')
    if len({row['profile_sha256'] for trial in trials for row in trial}) != 8:
        raise ValueError('recursion profiles are not independent')
    first, second, allowed, denied = trials[0]
    if ([(row['sites']['rd']['true_count'], row['sites']['rd']['false_count'])
         for row in (first, second)] != [(0, 1), (1, 0)]
            or first['sites']['rd']['compiled_occurrence'] != second['sites']['rd']['compiled_occurrence']
            or any([row['sites'] for row in trial] != [first['sites'], second['sites'],
                                                      allowed['sites'], denied['sites']]
                   for trial in trials)):
        raise ValueError('recursion RD pair differs')
    if ([(row['sites']['permission']['true_count'], row['sites']['permission']['false_count'])
         for row in (allowed, denied)] != [(0, 1), (1, 0)]
            or any(row['sites']['rd']['compiled_occurrence'] != first['sites']['rd']['compiled_occurrence']
                   for row in (allowed, denied))):
        raise ValueError('recursion permission pair differs')
    return [
        {'id': 'S03-RECURSE.guard.C1.S03-RECURSE-001.S03-RECURSE-002',
         'cases': [first['case'], second['case']], 'variants': ['rd_on', 'rd_off'],
         'compiled_occurrence': first['sites']['rd']['compiled_occurrence'],
         'rule': 'unique-cause-compatible/recursion-v1',
         'non_target_proof': 'same loopback peer, configured resolver and default permission policy',
         'verdict': 'eligible daemon release condition pair; independent review pending'},
        {'id': 'S03-RECURSE.guard.C2.S03-RECURSE-001.S03-RECURSE-003',
         'cases': [allowed['case'], denied['case']], 'variants': ['allowed', 'denied'],
         'compiled_occurrence': allowed['sites']['permission']['compiled_occurrence'],
         'rule': 'unique-cause-compatible/recursion-v1',
         'non_target_proof': 'same RD, loopback peer and explicit policy; only clients network differs',
         'verdict': 'eligible daemon release condition pair; independent review pending'},
    ]


def replay(output):
    record = json.loads((output / 'observations.json').read_text())
    pin = json.loads(PIN.read_text())
    if (record['binary_sha256'] != sha(BINARY)
            or sha(BINARY) != pin['nightly_condition_mapper']['binary_sha256']
            or record['source_sha256'] != sha(SOURCE)
            or record['collector_sha256'] != sha(Path(__file__))):
        raise ValueError('recursion measurement identity differs')
    llvm = llvm_tools()
    for repetition, trial in enumerate(record['repetitions'], 1):
        for case, row in zip(CASES, trial, strict=True):
            raw = output / f'{case}-{repetition}.profraw'
            if sha(raw) != row['profile_sha256']:
                raise ValueError('recursion raw profile differs')
            mapped, export_sha = sites(raw, output, llvm)
            if mapped != row['sites'] or export_sha != row['export_sha256']:
                raise ValueError('recursion profile replay differs')
            expected_reply = (REPLY_OFF if case == 'rd_off' else
                              REPLY_DENIED if case == 'denied' else REPLY_ON)
            if (bytes.fromhex(row['reply_hex']) != expected_reply
                    or row['case'] != {'rd_on': 'S03-RECURSE-001',
                                       'rd_off': 'S03-RECURSE-002',
                                       'allowed': 'S03-RECURSE-001',
                                       'denied': 'S03-RECURSE-003'}[case]
                    or row['variant'] != case
                    or row['policy_clients'] != (None if case in ('rd_on', 'rd_off')
                                                 else ['127.0.0.1/32'] if case == 'allowed' else [])
                    or row['reply_source_ip'] != '127.0.0.1'
                    or row['reply_source_port_matches_listener'] is not True
                    or row['upstream_request_count'] != (1 if case in ('rd_on', 'allowed') else 0)
                    or row['upstream_request_sha256'] != (
                        hashlib.sha256(Q_ON).hexdigest() if case in ('rd_on', 'allowed') else None)
                    or row['exit_code'] != 0):
                raise ValueError('recursion application replay differs')
    if pairs(record['repetitions']) != record['pairs']:
        raise ValueError('recursion pair replay differs')
    print(f'replayed eight tdnsd recursion profiles: {output}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    if args.replay:
        replay(args.replay.resolve())
        return
    pin = json.loads(PIN.read_text())
    if (run('git', 'rev-parse', 'HEAD:crates').strip() != pin['crate_tree']
            or sha(BINARY) != pin['nightly_condition_mapper']['binary_sha256']):
        raise ValueError('pinned daemon source or binary differs')
    output = Path(tempfile.mkdtemp(prefix='s03-daemon-recursion.', dir=ROOT / '.reference'))
    llvm = llvm_tools()
    trials = [[observe(case, repetition, output, llvm) for case in CASES]
              for repetition in (1, 2)]
    record = {'schema': 'technitiumdns-rs.s03-daemon-recursion-pair.v1',
              'crate_tree': pin['crate_tree'], 'source_sha256': sha(SOURCE),
              'collector_sha256': sha(Path(__file__)), 'binary_sha256': sha(BINARY),
              'configuration': 'Linux x86_64, default features, nightly release tdnsd',
              'repetitions': trials, 'pairs': pairs(trials),
              'review_status': 'pending independent review'}
    (output / 'observations.json').write_text(json.dumps(record, indent=2) + '\n')
    replay(output)
    print(output / 'observations.json')


if __name__ == '__main__':
    main()
