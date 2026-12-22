#!/usr/bin/env python3
"""Attribute isolated UDP destination pairs in the pinned instrumented tdnsd."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'crates/tdns-transport/src/udp_destination.rs'
PIN = ROOT / 'evidence/s03/release-instrumentation-a7dd593.json'
BINARY = ROOT / '.reference/s03-nightly-release.zwVtaX/target/release/tdnsd'
TOOLCHAIN = 'nightly-2026-11-09'
QUERY = bytes.fromhex('530101000001000000000000') + b'\x07example\x04test\x00' + bytes.fromhex('00010001')
SITES = {'new': (18, 12, 'Destination3new'),
         'send': (44, 23, 'Destination4send')}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*args):
    return subprocess.run(args, cwd=ROOT, check=True, capture_output=True, text=True).stdout


def llvm_tools():
    sysroot = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    return sysroot / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'


def branch(report, line, column, marker):
    found = []
    for data in report['data']:
        for fn in data['functions']:
            if marker not in fn['name']:
                continue
            for item in fn['branches']:
                if ((item[0], item[1]) == (line, column)
                        and Path(fn['filenames'][item[6]]).resolve() == SOURCE
                        and fn['count']):
                    found.append((fn, item))
    if len(found) != 1:
        raise ValueError(f'{marker}:{line}:{column}: active mapping ambiguous: {len(found)}')
    fn, item = found[0]
    expected_count = 2 if marker == 'Destination3new' else 1
    if fn['count'] != expected_count or sum(item[4:6]) != expected_count:
        raise ValueError(f'{marker}:{line}:{column}: unexpected evaluation count')
    return {'compiled_occurrence': fn['name'], 'line': line, 'column': column,
            'function_count': fn['count'], 'true_count': item[4],
            'false_count': item[5]}


def coverage(raw, binary, llvm, output):
    profile = output / (raw.stem + '.profdata')
    run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
    export = run(llvm / 'llvm-cov', 'export', binary,
                 f'-instr-profile={profile}', SOURCE)
    report = json.loads(export)
    return {name: branch(report, *site) for name, site in SITES.items()}, hashlib.sha256(export.encode()).hexdigest()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def observe(case, repetition, output, llvm):
    port = free_port()
    address = '0.0.0.0' if case == 'wildcard' else '127.0.0.1'
    raw = output / f'{case}-{repetition}.profraw'
    with (output / f'{case}-{repetition}.stdout').open('w') as stdout, (output / f'{case}-{repetition}.stderr').open('w') as stderr:
        daemon = subprocess.Popen([str(BINARY), '--admin-listen', '127.0.0.1:0',
                                   '--dns-listen', f'{address}:{port}'], cwd=ROOT,
                                  env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                                  stdout=stdout, stderr=stderr)
        try:
            time.sleep(0.7)
            if daemon.poll() is not None:
                raise ValueError(f'{case}: daemon exited before query')
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(3)
                client.sendto(QUERY, ('127.0.0.1', port))
                reply, peer = client.recvfrom(512)
            if (peer != ('127.0.0.1', port) or reply[:2] != QUERY[:2]
                    or len(reply) != 30 or reply[:4] != bytes.fromhex('53018105')
                    or reply[12:] != QUERY[12:]):
                raise ValueError(f'{case}: DNS refusal, ID, question or source differs')
        finally:
            if daemon.poll() is None:
                daemon.send_signal(signal.SIGTERM)
            try:
                daemon.wait(timeout=10)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait()
                raise ValueError(f'{case}: daemon did not exit cleanly')
    if daemon.returncode != 0 or not raw.is_file():
        raise ValueError(f'{case}: exit or coverage profile differs')
    sites, export_sha = coverage(raw, BINARY, llvm, output)
    expected = {name: ((site['function_count'], 0) if case == 'wildcard'
                       else (0, site['function_count'])) for name, site in sites.items()}
    if any((site['true_count'], site['false_count']) != expected[name]
           for name, site in sites.items()):
        raise ValueError(f'{case}: destination outcome differs')
    return {'case': f'S03-UDP-DEST-DAEMON-{case.upper()}',
            'application': 'REFUSED from 127.0.0.1 with matching ID and question',
            'response_hex': reply.hex(), 'response_source_ip': peer[0],
            'response_source_port_matches_listener': peer[1] == port,
            'exit_code': daemon.returncode, 'binary_sha256': sha(BINARY),
            'profile_sha256': sha(raw), 'export_sha256': export_sha,
            'sites': sites}


def validate_pairs(trials):
    if len(trials) != 2 or any(len(trial) != 2 for trial in trials):
        raise ValueError('two independent repetitions required')
    if len({row['profile_sha256'] for trial in trials for row in trial}) != 4:
        raise ValueError('profiles are not independent')
    pairs = []
    for name in SITES:
        left, right = trials[0]
        count = 2 if name == 'new' else 1
        if ([(row['sites'][name]['true_count'], row['sites'][name]['false_count'])
             for row in (left, right)] != [(count, 0), (0, count)]
                or any([row['sites'][name] for row in trial] !=
                       [left['sites'][name], right['sites'][name]] for trial in trials)
                or left['sites'][name]['compiled_occurrence'] != right['sites'][name]['compiled_occurrence']):
            raise ValueError(f'{name}: daemon pair attribution differs')
        pairs.append({'site': 'S03-UDP-DEST-D01' if name == 'new' else 'S03-UDP-DEST-D03',
                      'cases': [left['case'], right['case']],
                      'compiled_occurrence': left['sites'][name]['compiled_occurrence'],
                      'verdict': ('observed twice per process; invocation attribution pending'
                                  if name == 'new' else
                                  'eligible daemon release singleton pair; independent review pending')})
    return pairs


def replay(output):
    record = json.loads((output / 'observations.json').read_text())
    pin = json.loads(PIN.read_text())
    if (sha(BINARY) != pin['nightly_condition_mapper']['binary_sha256']
            or record['binary_sha256'] != sha(BINARY)
            or record['source_sha256'] != sha(SOURCE)
            or record['collector_sha256'] != sha(Path(__file__))):
        raise ValueError('pinned daemon or collector identity differs')
    llvm = llvm_tools()
    trials = []
    for repetition, trial in enumerate(record['repetitions'], 1):
        restored = []
        for case, observation in zip(('wildcard', 'concrete'), trial, strict=True):
            raw = output / f'{case}-{repetition}.profraw'
            if sha(raw) != observation['profile_sha256']:
                raise ValueError(f'{case}: raw profile differs')
            response = bytes.fromhex(observation['response_hex'])
            if (observation['case'] != f'S03-UDP-DEST-DAEMON-{case.upper()}'
                    or observation['application'] != 'REFUSED from 127.0.0.1 with matching ID and question'
                    or observation['exit_code'] != 0
                    or observation['binary_sha256'] != record['binary_sha256']
                    or observation['response_source_ip'] != '127.0.0.1'
                    or observation['response_source_port_matches_listener'] is not True
                    or response[:4] != bytes.fromhex('53018105')
                    or response[12:] != QUERY[12:] or len(response) != 30):
                raise ValueError(f'{case}: daemon application observation differs')
            sites, export_sha = coverage(raw, BINARY, llvm, output)
            if sites != observation['sites'] or export_sha != observation['export_sha256']:
                raise ValueError(f'{case}: daemon source mapping differs')
            restored.append(observation)
        trials.append(restored)
    if validate_pairs(trials) != record['pairs']:
        raise ValueError('daemon pair replay differs')
    print(f'replayed four tdnsd UDP destination profiles: {output}')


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
        raise ValueError('pinned runtime source or daemon binary differs')
    output = Path(tempfile.mkdtemp(prefix='s03-daemon-udp.', dir=ROOT / '.reference'))
    llvm = llvm_tools()
    trials = [[observe(case, repetition, output, llvm)
               for case in ('wildcard', 'concrete')] for repetition in (1, 2)]
    record = {'schema': 'technitiumdns-rs.s03-daemon-udp-destination-pairs.v1',
              'crate_tree': pin['crate_tree'], 'source_sha256': sha(SOURCE),
              'collector_sha256': sha(Path(__file__)), 'binary_sha256': sha(BINARY),
              'query_sha256': hashlib.sha256(QUERY).hexdigest(),
              'configuration': 'Linux x86_64, default features, nightly release tdnsd',
              'repetitions': trials, 'pairs': validate_pairs(trials),
              'review_status': 'pending independent review'}
    (output / 'observations.json').write_text(json.dumps(record, indent=2) + '\n')
    replay(output)
    print(output / 'observations.json')


if __name__ == '__main__':
    main()
