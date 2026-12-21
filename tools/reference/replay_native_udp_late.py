#!/usr/bin/env python3
"""Replay original S05-SHARING-002 late UDP packets through the Rust daemon."""

import argparse
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

from compare_policy_lists import require
from compare_resolver_udp_late import (
    expected_client_query, fixture, parsed, question_wire,
    validate_report as validate_original,
)
from replay_resolver_service import daemon, target


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-udp-late-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-udp-late-reference.json'
SOURCES = (
    'tools/reference/capture_native_udp_late.sh',
    'tools/reference/replay_native_udp_late.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_udp_late.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-udp-late-inputs.json',
    'evidence/s05/resolver-udp-late-reference.json',
    'crates/tdns-resolver/src/lib.rs',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/child.rs',
    'crates/tdns-resolver/src/backend/diagnostics.rs',
    'crates/tdns-resolver/src/backend/udp.rs',
    'crates/tdns-resolver/src/reply.rs',
    'crates/tdns-resolver/src/config.rs',
    'crates/tdns-cache/src/lib.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/main.rs',
    'crates/tdns-transport/src/ingress.rs',
    'crates/tdns-wire/src/datagram.rs',
    'Cargo.toml',
    'Cargo.lock',
)
CONTROLS = (
    'client answer changed',
    'premature client reply introduced',
    'warm peer work introduced',
    'injected packet changed',
)
PAIR_CONTROLS = ('daemon executable digest changed', 'daemon process reused')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def original_fixture():
    spec, _ = fixture()
    original = json.loads(ORIGINAL.read_bytes())
    validate_original(original, spec)
    for index, scenario in enumerate(spec['scenarios']):
        row = original['rows'][index]
        require(expected_client_query(spec, index).hex() == row['client_query_hex']
                and canonical_injections(spec, scenario) == row['injections']
                and peer_reply(bytes.fromhex(row['peer_query_hex']), spec,
                               scenario['name'], 0x0100,
                               spec['fresh_address']).hex() == row['correct_peer_response_hex'],
                f'native late-UDP packet constructors differ from original: {scenario["id"]}')
    return spec, original


def source_provenance(daemon_path):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'native late-UDP source has uncommitted changes')
    digests = {name: sha(ROOT / name) for name in SOURCES}
    for path, digest in digests.items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest,
                f'native late-UDP source not committed: {path}')
    return {'source_commit': commit, 'source_sha256': digests,
            'daemon_executable_sha256': sha(daemon_path),
            'rustc_version': subprocess.check_output(['rustc', '+1.99.1', '--version'],
                                                     text=True).strip(),
            'input_sha256': sha(INPUT), 'original_reference_sha256': sha(ORIGINAL)}


def check_sources():
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'native late-UDP source has uncommitted changes')
    for path in SOURCES:
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == sha(ROOT / path),
                f'native late-UDP source not committed: {path}')


def isolated_namespace():
    parent = os.environ.get('TDNS_LATE_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'native late-UDP replay requires a distinct network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes4 = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    routes6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({row['ifname'] for row in links} == {'lo'} and not routes4 and not routes6,
            'native late-UDP namespace has another interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


def peer_reply(peer_query, spec, name, ident, address):
    question = question_wire(name)
    require(peer_query[12:12 + len(question)] == question,
            'native late-UDP peer question changed')
    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, spec['ttl'], 4)
    answer += ipaddress.IPv4Address(address).packed
    opt = struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, 0)
    return struct.pack('!6H', ident, 0x8180, 1, 1, 0, 1) + question + answer + opt


def native_peer_query(wire, name, ident, udp_limit):
    require(len(wire) >= 11 and wire[-6:-2] == b'\0\0\x80\0',
            'native late-UDP peer DNSSEC OK differs')
    original_shape = wire[:-6] + b'\0\0\0\0' + wire[-2:]
    return parsed(original_shape, name, ident, udp_limit=udp_limit)


def canonical_injections(spec, scenario):
    name = scenario['name']
    query = expected_client_query(spec, spec['scenarios'].index(scenario))
    kinds = []
    for kind in scenario['injections']:
        if kind == 'full_wrong_id':
            wire = peer_reply(query, spec, name, 0x00ff, spec['old_address'])
        elif kind == 'three_byte_wrong_id':
            wire = b'\x00\xff\xff'
        elif kind == 'one_byte':
            wire = b'\xff'
        else:
            raise ValueError(f'unknown late-UDP injection: {kind}')
        kinds.append({'kind': kind, 'wire_hex': wire.hex()})
    return kinds


def capture(spec, folder):
    peer_ip, peer_port = spec['peer'].rsplit(':', 1)
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.bind((peer_ip, int(peer_port)))
    peer.settimeout(4)
    trace = folder / 'raw.jsonl'

    def observe(label, wire):
        with trace.open('a') as output:
            output.write(json.dumps({'event': label, 'wire_hex': wire.hex()}) + '\n')

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        control.bind(('127.0.0.1', 0))
        marker = b's05udp'
        control.sendto(marker, peer.getsockname())
        received, source = peer.recvfrom(32)
        require(received == marker and source == control.getsockname(),
                'native late-UDP peer observer control failed')

    processes = []
    rows = []
    try:
        with daemon(peer, views=[{'clients': '0.0.0.0/0', 'default': target(peer)}],
                    processes=processes, client_ms=spec['client_timeout_ms'],
                    worker_ms=spec['forwarder_timeout_ms']) as (_, listener):
            for index, scenario in enumerate(spec['scenarios']):
                name = scenario['name']
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.bind(('127.0.0.1', 0))
                    client.connect(listener)
                    client.settimeout(4)
                    query = expected_client_query(spec, index)
                    observe('client_query', query)
                    client.send(query)
                    upstream, peer_source = peer.recvfrom(4096)
                    observe('peer_query', upstream)
                    peer_id = int.from_bytes(upstream[:2], 'big')
                    native_peer_query(upstream, name, peer_id, spec['udp_limit'])
                    require(peer_source[0] == '127.0.0.1',
                            'native late-UDP peer source changed')
                    wrong_id = (peer_id - 1) & 0xffff
                    injected = []
                    for kind in scenario['injections']:
                        if kind == 'full_wrong_id':
                            wire = peer_reply(upstream, spec, name, wrong_id,
                                              spec['old_address'])
                        elif kind == 'three_byte_wrong_id':
                            wire = wrong_id.to_bytes(2, 'big') + b'\xff'
                        elif kind == 'one_byte':
                            wire = b'\xff'
                        else:
                            raise ValueError(f'unknown late-UDP injection: {kind}')
                        observe(kind, wire)
                        peer.sendto(wire, peer_source)
                        normalized_wire = (b'\x00\xff' + wire[2:]
                                           if kind != 'one_byte' else wire)
                        injected.append({'kind': kind,
                                         'wire_hex': normalized_wire.hex()})
                        time.sleep(spec['injection_gap_ms'] / 1000)
                    early_client, _, _ = select.select([client], [], [],
                                                        spec['observation_ms'] / 1000)
                    early_peer, _, _ = select.select([peer], [], [], 0)
                    if early_client:
                        observe('premature_client_reply', client.recv(4096))
                    if early_peer:
                        unexpected_peer, _ = peer.recvfrom(4096)
                        observe('unexpected_peer_query', unexpected_peer)
                    require(not early_client and not early_peer,
                            'native late-UDP lookup completed or retried before correlated release')
                    correct = peer_reply(upstream, spec, name, peer_id,
                                         spec['fresh_address'])
                    observe('correct_peer_reply', correct)
                    peer.sendto(correct, peer_source)
                    cold_wire = client.recv(4096)
                    observe('cold_client_reply', cold_wire)
                    cold = parsed(cold_wire, name, spec['first_id'] + index,
                                  answer=spec['fresh_address'], ttl=spec['ttl'],
                                  udp_limit=spec['udp_limit'])
                    warm_id = spec['first_id'] + index + 100
                    warm_query = bytearray(query)
                    warm_query[:2] = warm_id.to_bytes(2, 'big')
                    observe('warm_client_query', warm_query)
                    client.send(warm_query)
                    warm_wire = client.recv(4096)
                    observe('warm_client_reply', warm_wire)
                    warm = parsed(warm_wire, name, warm_id,
                                  answer=spec['fresh_address'],
                                  udp_limit=spec['udp_limit'])
                    require(spec['ttl'] - 3 <= warm['ttl'] <= spec['ttl'],
                            'native late-UDP warm TTL outside bounded cache window')
                    late_peer, _, _ = select.select([peer], [], [],
                                                     spec['observation_ms'] / 1000)
                    rows.append({'scenario': scenario['id'], 'client_source': '127.0.0.1',
                                 'injections': injected, 'peer_wrong_id_relation': -1,
                                 'observation_window_ms': spec['observation_ms'],
                                 'early_client_reply': False,
                                 'early_peer_request': False, 'cold': cold,
                                 'warm': warm, 'peer_requests': [1, int(bool(late_peer))],
                                 'peer_observer_control': True,
                                 'direct_cache_metadata_observed': False})
                    require(not late_peer, 'native late-UDP peer queried on warm lookup')
    finally:
        peer.close()
    require(len(processes) == 1, 'native late-UDP daemon process missing')
    return rows, processes[0].pid


def validate_rows(rows, spec):
    require(len(rows) == len(spec['scenarios']), 'native late-UDP scenario count changed')
    for index, (row, scenario) in enumerate(zip(rows, spec['scenarios'], strict=True)):
        require(row['scenario'] == scenario['id'] and row['client_source'] == '127.0.0.1'
                and row['injections'] == canonical_injections(spec, scenario)
                and row['peer_wrong_id_relation'] == -1
                and row['observation_window_ms'] == spec['observation_ms']
                and row['early_client_reply'] is False
                and row['early_peer_request'] is False
                and row['cold'] == {'id': spec['first_id'] + index,
                                    'answer': spec['fresh_address'],
                                    'ttl': spec['ttl'], 'rcode': 0}
                and row['warm']['id'] == spec['first_id'] + index + 100
                and row['warm']['answer'] == spec['fresh_address']
                and row['warm']['rcode'] == 0
                and type(row['warm']['ttl']) is int
                and spec['ttl'] - 3 <= row['warm']['ttl'] <= spec['ttl']
                and row['peer_requests'] == [1, 0]
                and row['peer_observer_control'] is True
                and row['direct_cache_metadata_observed'] is False,
                f'native late-UDP result differs: {scenario["id"]}')


def normalized(report):
    result = copy.deepcopy(report)
    del result['process_id']
    for row, compared in zip(result['rows'], result['comparison'], strict=True):
        row['warm']['ttl'] = 60
        compared['rust_warm']['ttl'] = 60
    return result


def comparison(rows, original):
    return [{'scenario': row['scenario'],
             'original_cold': original['comparison'][index],
             'rust_cold': row['cold'],
             'original_stage': original['rows'][index]['client_reply_stage'],
             'rust_stage': 'after_correlated_release',
             'rust_warm': row['warm'],
             'rust_direct_cache_metadata': 'not observed'}
            for index, row in enumerate(rows)]


def negative_controls(rows, spec):
    def reject(label, change):
        altered = copy.deepcopy(rows)
        change(altered)
        try:
            validate_rows(altered, spec)
        except ValueError as error:
            require('native late-UDP result differs' in str(error),
                    f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'native late-UDP negative control accepted: {label}')

    reject(CONTROLS[0], lambda value: value[0]['cold'].__setitem__('answer', '192.0.2.1'))
    reject(CONTROLS[1], lambda value: value[0].__setitem__('early_client_reply', True))
    reject(CONTROLS[2], lambda value: value[1].__setitem__('peer_requests', [1, 1]))
    reject(CONTROLS[3], lambda value: value[1]['injections'][0].__setitem__(
        'wire_hex', '00feff'))


def validate_report(report, *, current=True):
    spec, original = original_fixture()
    build = report['provenance']
    commit = build['source_commit']
    require(report['case'] == spec['case'] and report['path'] == '--resolver-config/udp'
            and len(commit) == 40 and bytes.fromhex(commit)
            and build['rustc_version'].startswith('rustc 1.99.1 ')
            and build['input_sha256'] == sha(INPUT)
            and build['original_reference_sha256'] == sha(ORIGINAL)
            and len(build['daemon_executable_sha256']) == 64
            and bytes.fromhex(build['daemon_executable_sha256'])
            and type(report['process_id']) is int and report['process_id'] > 0
            and set(build['source_sha256']) == set(SOURCES)
            and report['controls_rejected'] == list(CONTROLS),
            'native late-UDP provenance or controls changed')
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=ROOT, capture_output=True).returncode == 0,
            'native late-UDP source is not an ancestor')
    for path, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not current or sha(ROOT / path) == digest),
                f'native late-UDP source changed: {path}')
    validate_rows(report['rows'], spec)
    negative_controls(report['rows'], spec)
    require(report['comparison'] == comparison(report['rows'], original),
            'native late-UDP reference comparison changed')


def compare_independent(first_path, second_path, *, current=True):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate_report(first, current=current)
    validate_report(second, current=current)
    compare_report_identity(first, second)
    altered = copy.deepcopy(second)
    altered['provenance']['daemon_executable_sha256'] = '0' * 64
    try:
        compare_report_identity(first, altered)
    except ValueError as error:
        require('normalized independent results differ' in str(error),
                f'daemon digest control rejected for wrong reason: {error}')
    else:
        raise ValueError('native late-UDP daemon digest control accepted')
    altered = copy.deepcopy(second)
    altered['process_id'] = first['process_id']
    try:
        compare_report_identity(first, altered)
    except ValueError as error:
        require('daemon process reused' in str(error),
                f'process control rejected for wrong reason: {error}')
    else:
        raise ValueError('native late-UDP process-reuse control accepted')
    return {'case': first['case'], 'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'reports': [str(first_path), str(second_path)],
            'sha256': [sha(first_path), sha(second_path)],
            'process_ids': [first['process_id'], second['process_id']],
            'controls_rejected': list(CONTROLS) + list(PAIR_CONTROLS),
            'direct_cache_metadata': 'not observed'}


def compare_report_identity(first, second):
    require(first['process_id'] != second['process_id'],
            'native late-UDP daemon process reused')
    require(normalized(first) == normalized(second),
            'native late-UDP normalized independent results differ')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', nargs='?')
    parser.add_argument('--check-sources', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--compare', nargs=2, type=Path, metavar=('FIRST', 'SECOND'))
    args = parser.parse_args()
    if args.check_sources:
        require(args.daemon is None and args.report is None and args.compare is None,
                'source check does not capture')
        check_sources()
        print('native late-UDP source map verified')
        return
    if args.report is not None:
        require(args.daemon is None and args.compare is None,
                'offline validation does not capture')
        validate_report(json.loads(args.report.read_bytes()))
        print('native late-UDP report verified offline')
        return
    if args.compare is not None:
        require(args.daemon is None, 'independent comparison does not capture')
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    require(args.daemon is not None and Path.cwd().resolve() == ROOT,
            'native late-UDP capture requires executable and repository root')
    isolated_namespace()
    daemon_path = (ROOT / args.daemon).resolve()
    require(daemon_path.is_file(), 'native late-UDP daemon missing')
    spec, original = original_fixture()
    folder_root = ROOT / '.reference/native-udp-late-runs'
    folder_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=folder_root))
    try:
        rows, process_id = capture(spec, folder)
        report = {'case': spec['case'], 'path': '--resolver-config/udp',
                  'provenance': source_provenance(daemon_path),
                  'process_id': process_id, 'rows': rows,
                  'comparison': comparison(rows, original),
                  'controls_rejected': list(CONTROLS)}
        (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
        validate_report(report)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
