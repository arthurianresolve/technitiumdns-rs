#!/usr/bin/env python3
"""Replay the original S05-FORWARD-002 incomplete-TC fixture on the Rust daemon."""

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

from compare_policy_lists import require
from compare_resolver_tc_incomplete import normal_packet, validate_report as validate_original
from compare_resolver_ecs_wire import question_wire
from policy_report_wire import record_sections
from replay_resolver_service import daemon, target


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-tc-incomplete-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-tc-incomplete-reference.json'
PEER = ('127.0.0.11', 53012)
SOURCES = (
    'tools/reference/capture_native_tc_incomplete.sh',
    'tools/reference/replay_native_tc_incomplete.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_tc_incomplete.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-tc-incomplete-inputs.json',
    'evidence/s05/resolver-tc-incomplete-reference.json',
    'crates/tdns-resolver/src/lib.rs',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/udp.rs',
    'crates/tdns-resolver/src/reply.rs',
    'crates/tdns-resolver/src/config.rs',
    'crates/tdns-cache/src/lib.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/main.rs',
    'crates/tdns-wire/src/datagram.rs',
    'Cargo.toml',
    'Cargo.lock',
)
SINGLE_CONTROLS = (
    'client A answer changed', 'warm peer work introduced',
    'TCP retry ID changed', 'peer observer missing',
)
PAIR_CONTROLS = ('daemon executable digest changed', 'daemon process reused')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture():
    inputs = json.loads(INPUT.read_bytes())
    original = json.loads(ORIGINAL.read_bytes())
    validate_original(original, INPUT)
    require(inputs['case'] == 'S05-FORWARD-002'
            and inputs['scenario'] == 'correlated_incomplete_tc_udp',
            'native TC fixture changed')
    return inputs, original


def isolated_namespace():
    parent = os.environ.get('TDNS_TC_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'native TC replay requires a distinct network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    routes6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({link['ifname'] for link in links} == {'lo'} and not routes and not routes6,
            'native TC replay namespace has another interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


def read_exact(stream, length):
    output = bytearray()
    while len(output) < length:
        part = stream.recv(length - len(output))
        require(part, 'native TC peer TCP frame ended early')
        output.extend(part)
    return bytes(output)


def query(inputs, ident):
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, 0)
    return struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + question_wire(inputs['name']) + opt


def incomplete_reply(upstream, inputs):
    question = question_wire(inputs['name'])
    require(upstream[12:12 + len(question)] == question,
            'native TC upstream question changed')
    return struct.pack('!6H', int.from_bytes(upstream[:2], 'big'), 0x8380, 1, 1, 0, 0) + question


def complete_reply(upstream, inputs):
    question = question_wire(inputs['name'])
    address = ipaddress.IPv4Address(inputs['address']).packed
    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, inputs['ttl'], len(address)) + address
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, 0)
    return (struct.pack('!6H', int.from_bytes(upstream[:2], 'big'), 0x8180, 1, 1, 0, 1)
            + question + answer + opt)


def capture(inputs, folder):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    udp.bind(PEER)
    tcp.bind(PEER)
    udp.settimeout(4)
    tcp.settimeout(4)
    tcp.listen(1)
    trace = folder / 'raw.jsonl'

    def observe(label, wire):
        with trace.open('a') as output:
            output.write(json.dumps({'event': label, 'wire_hex': wire.hex()}) + '\n')

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        control.bind(('127.0.0.1', 0))
        marker = b's5tc'
        control.sendto(marker, PEER)
        received, source = udp.recvfrom(32)
        require(received == marker and source == control.getsockname(),
                'native TC UDP peer observer control failed')
    with socket.create_connection(PEER, timeout=4) as control:
        connection, source = tcp.accept()
        with connection:
            require(source == control.getsockname(),
                    'native TC TCP peer observer control failed')

    processes = []
    route = target(udp, '127.0.0.1')
    exchanges = []
    peer_rows = []
    accepted = None
    try:
        with daemon(udp, views=[{'clients': '0.0.0.0/0', 'default': route}],
                    processes=processes, client_ms=2000,
                    worker_ms=2000) as (_, listener):
            for index, source_ip in enumerate(inputs['client_sources']):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.bind((source_ip, 0))
                    client.connect(listener)
                    client.settimeout(4)
                    ident = inputs['first_id'] + index
                    request = query(inputs, ident)
                    observe('client_query', request)
                    client.send(request)
                    before = len(peer_rows)
                    if index == 0:
                        upstream, udp_source = udp.recvfrom(4096)
                        observe('peer_udp_query', upstream)
                        udp_id = normal_packet(upstream.hex(), inputs, label='native UDP peer query')
                        malformed = incomplete_reply(upstream, inputs)
                        observe('peer_udp_incomplete_tc', malformed)
                        udp.sendto(malformed, udp_source)
                        peer_rows.append({'transport': 'udp', 'id': udp_id,
                                          'incomplete_tc': True})

                        ready, _, _ = select.select([tcp, client], [], [], 4)
                        if client in ready:
                            early = client.recv(4096)
                            observe('client_response_before_tcp', early)
                            require(False, 'native TC client replied before TCP retry: '
                                    f'rcode={early[3] & 15 if len(early) >= 4 else "short"}')
                        require(tcp in ready, 'native TC had no TCP retry or client reply in four seconds')
                        accepted, tcp_source = tcp.accept()
                        accepted.settimeout(4)
                        prefix = read_exact(accepted, 2)
                        length = int.from_bytes(prefix, 'big')
                        require(12 <= length <= 4096,
                                'native TC retry TCP frame length changed')
                        tcp_query = read_exact(accepted, length)
                        observe('peer_tcp_query', tcp_query)
                        tcp_id = normal_packet(tcp_query.hex(), inputs,
                                               label='native TCP peer query')
                        require(tcp_source[0] == '127.0.0.1',
                                'native TC retry TCP source changed')
                        full = complete_reply(tcp_query, inputs)
                        observe('peer_tcp_complete', full)
                        accepted.sendall(len(full).to_bytes(2, 'big') + full)
                        peer_rows.append({'transport': 'tcp', 'id': tcp_id,
                                          'answer': inputs['address']})
                    response = client.recv(4096)
                    observe('client_response', response)
                    normal_packet(response.hex(), inputs, ident=ident,
                                  response=True, answer=True, label='native client response')
                    answer, _, _ = record_sections(response)
                    exchanges.append({'source': source_ip, 'id': ident,
                                      'rcode': response[3] & 15,
                                      'address': str(ipaddress.IPv4Address(answer[0].data)),
                                      'ttl': answer[0].ttl,
                                      'peer_requests': len(peer_rows) - before})
            ready, _, _ = select.select([udp, tcp, accepted], [], [], inputs['quiet_ms'] / 1000)
            late = any(sock in ready for sock in (udp, tcp))
            if accepted in ready:
                late = late or bool(accepted.recv(1, socket.MSG_PEEK))
    finally:
        if accepted is not None:
            accepted.close()
        udp.close()
        tcp.close()
    require(len(processes) == 1, 'native TC daemon process observer missing')
    return {'case': inputs['case'], 'scenario': inputs['scenario'],
            'client_sources': [row['source'] for row in exchanges],
            'client_rcodes': [row['rcode'] for row in exchanges],
            'client_addresses': [row['address'] for row in exchanges],
            'client_ttls': [row['ttl'] for row in exchanges],
            'peer_transports': [row['transport'] for row in peer_rows],
            'peer_requests': [row['peer_requests'] for row in exchanges],
            'udp_tc': peer_rows[0]['incomplete_tc'],
            'udp_incomplete': True,
            'udp_tcp_id_same': peer_rows[0]['id'] == peer_rows[1]['id'],
            'tcp_answer': peer_rows[1]['answer'], 'late_peer_request': late,
            'peer_observer_udp': True, 'peer_observer_tcp': True,
            'cache_record_observed': False}, processes[0].pid


def expected_from_original(original):
    result = original['result']
    return {key: result[key] for key in (
        'client_rcodes', 'client_addresses', 'client_ttls',
        'peer_transports', 'peer_requests', 'udp_tc', 'udp_incomplete',
        'udp_tcp_id_same', 'tcp_answer')}


def compare_to_original(result, original):
    expected = expected_from_original(original)
    differences = {key: {'original': value, 'rust': result[key]}
                   for key, value in expected.items() if result[key] != value}
    return {'differences': differences,
            'rust_cache_metadata': 'not observed',
            'rust_udp_parse_exception_category': 'not observed'}


def validate_candidate(result, inputs, original):
    expected = expected_from_original(original)
    require(all(result[key] == value for key, value in expected.items()),
            'native TC candidate differs from pinned original client or peer outcome')
    require(result['case'] == inputs['case'] and result['scenario'] == inputs['scenario']
            and result['client_sources'] == inputs['client_sources']
            and result['late_peer_request'] is False
            and result['peer_observer_udp'] is True
            and result['peer_observer_tcp'] is True
            and result['cache_record_observed'] is False,
            'native TC candidate observer or cache evidence changed')


def negative_controls(result, inputs, original):
    def reject(label, reason, change):
        altered = copy.deepcopy(result)
        change(altered)
        try:
            validate_candidate(altered, inputs, original)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'native TC negative control accepted: {label}')

    reject(SINGLE_CONTROLS[0], 'differs from pinned original', lambda row:
           row['client_addresses'].__setitem__(1, '192.0.2.43'))
    reject(SINGLE_CONTROLS[1], 'differs from pinned original', lambda row:
           row['peer_requests'].__setitem__(1, 1))
    reject(SINGLE_CONTROLS[2], 'differs from pinned original', lambda row:
           row.__setitem__('udp_tcp_id_same', False))
    reject(SINGLE_CONTROLS[3], 'observer or cache evidence', lambda row:
           row.__setitem__('peer_observer_tcp', False))


def provenance(daemon_path):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    digests = {name: sha(ROOT / name) for name in SOURCES}
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    committed = not dirty
    if committed:
        for path, digest in digests.items():
            blob = subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT)
            require(hashlib.sha256(blob).hexdigest() == digest,
                    f'native TC source not committed: {path}')
    return {'source_commit': commit, 'source_committed': committed,
            'source_sha256': digests, 'daemon_executable_sha256': sha(daemon_path),
            'rustc_version': subprocess.check_output(['rustc', '+1.99.1', '--version'],
                                                     text=True).strip(),
            'input_sha256': sha(INPUT), 'original_reference_sha256': sha(ORIGINAL)}


def validate_report(report, *, require_current=True):
    inputs, original = fixture()
    build = report['provenance']
    commit = build['source_commit']
    require(report['case'] == inputs['case'] and report['scenario'] == inputs['scenario']
            and report['path'] == '--resolver-config/udp'
            and build['source_committed'] is True
            and build['input_sha256'] == sha(INPUT)
            and build['original_reference_sha256'] == sha(ORIGINAL)
            and build['rustc_version'].startswith('rustc 1.99.1 ')
            and len(commit) == 40 and bytes.fromhex(commit)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False, capture_output=True).returncode == 0
            and len(build['daemon_executable_sha256']) == 64
            and bytes.fromhex(build['daemon_executable_sha256'])
            and set(build['source_sha256']) == set(SOURCES)
            and type(report['process_id']) is int and report['process_id'] > 0,
            'native TC candidate source or process identity changed')
    for path, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'native TC candidate source changed: {path}')
    validate_candidate(report['result'], inputs, original)
    negative_controls(report['result'], inputs, original)
    require(report['controls_rejected'] == list(SINGLE_CONTROLS)
            and report['reference_comparison'] == compare_to_original(report['result'], original),
            'native TC candidate comparison or controls changed')


def check_sources():
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'native TC replay sources have uncommitted changes')
    for path in SOURCES:
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == sha(ROOT / path),
                f'native TC replay source not committed: {path}')
    return commit


def compare_independent(first_path, second_path, *, require_current=True):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate_report(first, require_current=require_current)
    validate_report(second, require_current=require_current)
    compare_report_identity(first, second)
    altered = copy.deepcopy(second)
    altered['provenance']['daemon_executable_sha256'] = '0' * 64
    require(altered['provenance']['daemon_executable_sha256'] !=
            first['provenance']['daemon_executable_sha256'],
            'native TC daemon digest control not changed')
    try:
        compare_report_identity(first, altered)
    except ValueError as error:
        require('normalized observations differ' in str(error),
                'native TC daemon digest control rejected for wrong reason')
    else:
        raise ValueError('native TC daemon digest control accepted')
    altered = copy.deepcopy(second)
    altered['process_id'] = first['process_id']
    try:
        compare_report_identity(first, altered)
    except ValueError as error:
        require('daemon process reused' in str(error),
                'native TC process control rejected for wrong reason')
    else:
        raise ValueError('native TC daemon process reuse accepted')
    return {'case': first['case'], 'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'first_report': str(first_path), 'first_sha256': sha(first_path),
            'second_report': str(second_path), 'second_sha256': sha(second_path),
            'process_ids': [first['process_id'], second['process_id']],
            'controls_rejected': first['controls_rejected'] + list(PAIR_CONTROLS),
            'rust_cache_metadata': 'not observed'}


def compare_report_identity(first, second):
    require(first['process_id'] != second['process_id'],
            'native TC independent daemon process reused')
    one = {key: value for key, value in first.items() if key != 'process_id'}
    two = {key: value for key, value in second.items() if key != 'process_id'}
    require(one == two, 'native TC independent normalized observations differ')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', nargs='?', help='tdnsd executable for isolated capture')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--compare', nargs=2, type=Path, metavar=('FIRST', 'SECOND'))
    parser.add_argument('--check-sources', action='store_true')
    args = parser.parse_args()
    if args.check_sources:
        require(args.daemon is None and args.report is None and args.compare is None,
                'source check does not start a capture')
        print(check_sources())
        return
    if args.compare is not None:
        require(args.daemon is None and args.report is None,
                'independent comparison does not start capture')
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    if args.report is not None:
        require(args.daemon is None, 'offline report validation does not start daemon')
        validate_report(json.loads(args.report.read_bytes()))
        print('Committed native TC candidate evidence verified offline.')
        return
    require(args.daemon is not None and Path.cwd().resolve() == ROOT,
            'native TC capture requires daemon and repository root')
    isolated_namespace()
    daemon_path = (ROOT / args.daemon).resolve()
    require(daemon_path.is_file(), 'native TC daemon executable missing')
    inputs, original = fixture()
    run_root = ROOT / '.reference/native-tc-incomplete-runs'
    run_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=run_root))
    try:
        result, process_id = capture(inputs, folder)
        comparison = {'case': inputs['case'], 'scenario': inputs['scenario'],
                      'path': '--resolver-config/udp', 'provenance': provenance(daemon_path),
                      'process_id': process_id, 'result': result,
                      'reference_comparison': compare_to_original(result, original),
                      'controls_rejected': []}
        (folder / 'comparison.json').write_text(json.dumps(comparison, indent=2) + '\n')
        validate_candidate(result, inputs, original)
        negative_controls(result, inputs, original)
        comparison['controls_rejected'] = list(SINGLE_CONTROLS)
        (folder / 'comparison.json').write_text(json.dumps(comparison, indent=2) + '\n')
        if comparison['provenance']['source_committed']:
            validate_report(comparison)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
