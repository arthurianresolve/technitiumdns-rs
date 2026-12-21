#!/usr/bin/env python3
"""Replay the pinned SOA/EDE admission inputs through the Rust UDP daemon."""

import argparse
import copy
import hashlib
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
from compare_resolver_negative_malformed import validate_report as validate_original
from policy_report_wire import read_name, record_sections


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-negative-malformed-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-negative-malformed-reference.json'
SOURCES = (
    'tools/reference/capture_native_negative_malformed.sh',
    'tools/reference/replay_native_negative_malformed.py',
    'tools/reference/compare_resolver_negative_malformed.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-negative-malformed-inputs.json',
    'evidence/s05/resolver-negative-malformed-reference.json',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/child.rs',
    'crates/tdns-resolver/src/backend/diagnostics.rs',
    'crates/tdns-resolver/src/backend/udp.rs',
    'crates/tdns-resolver/src/config.rs',
    'crates/tdns-resolver/src/lib.rs',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/reply.rs',
    'crates/tdns-cache/src/lib.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/main.rs',
    'crates/tdns-wire/src/datagram.rs',
    'Cargo.toml',
    'Cargo.lock',
)
CONTROLS = (
    'client result changed',
    'peer work changed',
    'client diagnostic changed',
    'source digest changed',
    'paired daemon digest differs',
    'daemon process reused',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture():
    spec = json.loads(INPUT.read_bytes())
    original = json.loads(ORIGINAL.read_bytes())
    validate_original(original, spec)
    require(len(original['rows']) == len(spec['scenarios']) * 2,
            'negative-admission reference row count changed')
    return spec, original


def source_commit():
    commit = os.environ.get('TDNS_NATIVE_NEG_SOURCE_COMMIT') or subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'native negative-admission replay source is uncommitted')
    digests = {name: sha(ROOT / name) for name in SOURCES}
    for path, digest in digests.items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest,
                f'native negative-admission source changed: {path}')
    return commit, digests


def isolated_namespace():
    parent = os.environ.get('TDNS_NATIVE_NEG_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'native negative-admission capture requires a distinct network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    routes6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({row['ifname'] for row in links} == {'lo'} and not routes and not routes6,
            'native negative-admission namespace has another interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


def question(wire, name):
    require(len(wire) >= 12, 'negative-admission packet too short')
    ident, flags, count, answers, authority, additional = struct.unpack_from('!6H', wire)
    actual, end = read_name(wire, 12)
    require(actual == name and count == 1 and wire[end:end + 4] == b'\0\1\0\1',
            'native negative-admission question differs')
    return ident, flags, answers, authority, additional


def ede_options(records):
    options = []
    for record in records:
        if record.kind != 41:
            continue
        data = record.data
        offset = 0
        while offset < len(data):
            require(offset + 4 <= len(data), 'client EDNS option header is incomplete')
            code, length = struct.unpack_from('!HH', data, offset)
            offset += 4
            require(offset + length <= len(data), 'client EDNS option payload is incomplete')
            payload = data[offset:offset + length]
            offset += length
            if code == 15:
                options.append({'code': int.from_bytes(payload[:2], 'big') if len(payload) >= 2 else None,
                                'text': payload[2:].decode('utf-8', errors='replace') if len(payload) >= 2 else None,
                                'length': length})
    return options


def soa_rdata(wire, record):
    primary, end = read_name(wire, record.offset)
    responsible, end = read_name(wire, end)
    require(end + 20 == record.offset + len(record.data),
            'native SOA RDATA length differs')
    serial, refresh, retry, expire, minimum = struct.unpack_from('!5I', wire, end)
    return {'primary': primary, 'responsible': responsible,
            'serial': serial, 'refresh': refresh, 'retry': retry,
            'expire': expire, 'minimum': minimum}


def typed_response(wire, name, ident, spec):
    got, flags, answers, authority, additional = question(wire, name)
    require(got == ident and flags & 0x8000, 'native client response identity differs')
    answer_records, authority_records, additional_records = record_sections(wire)
    require(len(answer_records) == answers and len(authority_records) == authority
            and len(additional_records) == additional,
            'native client response section count differs')
    soa = [record for record in authority_records if record.kind == 6]
    require(len(soa) <= 1, 'native client returned multiple SOA records')
    soa_ttl = None
    if soa:
        soa_ttl = soa[0].ttl
        require(0 <= soa_ttl <= spec['soa_ttl'], 'native SOA TTL exceeds peer TTL')
        if soa_ttl >= spec['soa_ttl'] - 2:
            soa_ttl = spec['soa_ttl']
    return {'id': ident, 'flags': flags, 'rcode': flags & 15,
            'answer_count': answers,
            'soa_owner': soa[0].owner if soa else None, 'soa_ttl': soa_ttl,
            'soa_rdata': soa_rdata(wire, soa[0]) if soa else None,
            'ede': ede_options(additional_records)}


def record_raw(folder, event, wire):
    with (folder / 'raw.jsonl').open('a') as output:
        output.write(json.dumps({'event': event, 'wire_hex': wire.hex()}) + '\n')


def read_ready(proc, label):
    line = proc.stdout.readline()
    require(line, f'native negative-admission daemon ended before {label} readiness')
    return line.strip()


def capture(binary, folder, spec, original):
    peer_addr = ('127.0.0.12', 8855)
    listener = ('127.0.0.1', 54059)
    require(spec['peer'] == f'{peer_addr[0]}:{peer_addr[1]}'
            and spec['listen'] == f'{listener[0]}:{listener[1]}',
            'negative-admission fixed endpoints changed')
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.bind(peer_addr)
    peer.settimeout(4)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as observer:
        observer.bind(('127.0.0.1', 0))
        marker = b's05neg'
        observer.sendto(marker, peer_addr)
        got, source = peer.recvfrom(128)
        require(got == marker and source == observer.getsockname(),
                'native negative-admission peer observer control failed')
    config = {'views': [{'clients': '127.0.0.1/32', 'default': {
        'mode': 'udp', 'address': spec['peer'], 'validate': False, 'source': '127.0.0.1'}}],
        'limits': {'client_ms': spec['client_timeout_ms'],
                   'worker_ms': spec['forwarder_timeout_ms'], 'failure_secs': 10}}
    config_path = folder / 'resolver.json'
    config_path.write_text(json.dumps(config))
    cmd = [str(binary), '--admin-listen', '127.0.0.1:0', '--dns-listen', spec['listen'],
           '--resolver-config', str(config_path)]
    rows = []
    with (folder / 'daemon.stderr').open('w') as error_log:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=error_log,
                                text=True)
        try:
            require(read_ready(proc, 'admin').startswith('admin listening on '),
                    'native negative-admission admin readiness differs')
            require(read_ready(proc, 'DNS') == f'DNS listening on {spec["listen"]}',
                    'native negative-admission DNS readiness differs')
            for index, expected in enumerate(original['rows']):
                scenario = spec['scenarios'][index // 2]
                phase = 'cold' if index % 2 == 0 else 'warm'
                name = scenario['name']
                request = bytes.fromhex(expected['client_query_hex'])
                ident, flags, answers, authority, additional = question(request, name)
                require(ident == spec['first_id'] + index and flags == 0x0100
                        and (answers, authority, additional) == (0, 0, 1),
                        'negative-admission client input differs from pinned original')
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.bind(('127.0.0.1', 0))
                    client.connect(listener)
                    client.send(request)
                    record_raw(folder, f'{scenario["id"]}/{phase}/client_query', request)
                    deadline = time.monotonic() + 4
                    peers = []
                    response = None
                    while time.monotonic() < deadline and response is None:
                        ready, _, _ = select.select([peer, client], [], [],
                                                    max(0, deadline - time.monotonic()))
                        if peer in ready:
                            upstream, source = peer.recvfrom(4096)
                            require(source[0] == '127.0.0.1' and 0 < source[1] <= 65535,
                                    'native negative-admission peer source differs')
                            upstream_id, upstream_flags, a, ns, ar = question(upstream, name)
                            require(not upstream_flags & 0x8000 and (a, ns) == (0, 0)
                                    and ar in (0, 1) and len(peers) < 4,
                                    'native negative-admission peer query shape differs')
                            upstream_answers, upstream_authority, upstream_additional = record_sections(upstream)
                            require(not upstream_answers and not upstream_authority
                                    and len(upstream_additional) == ar
                                    and (not ar or (upstream_additional[0].kind == 41
                                                    and 512 <= upstream_additional[0].dns_class <= 4096
                                                    and upstream_additional[0].data == b'')),
                                    'native negative-admission peer EDNS differs')
                            record_raw(folder, f'{scenario["id"]}/{phase}/peer_query', upstream)
                            template = bytes.fromhex(original['rows'][index // 2 * 2]['peer'][0]['response_hex'])
                            response_to_peer = upstream_id.to_bytes(2, 'big') + template[2:]
                            record_raw(folder, f'{scenario["id"]}/{phase}/peer_reply', response_to_peer)
                            peer.sendto(response_to_peer, source)
                            peers.append({'edns': ar == 1, 'query_id': upstream_id,
                                          'flags': upstream_flags,
                                          'udp_limit': upstream_additional[0].dns_class if ar else None})
                        if client in ready:
                            response = client.recv(4096)
                    require(response is not None, f'native client timed out: {scenario["id"]}/{phase}')
                    record_raw(folder, f'{scenario["id"]}/{phase}/client_reply', response)
                    typed = typed_response(response, name, ident, spec)
                    late = bool(select.select([peer], [], [], spec['observation_ms'] / 1000)[0])
                    rows.append({'scenario': scenario['id'], 'phase': phase,
                                 'client': typed, 'peer_requests': len(peers),
                                 'peer_edns': [item['edns'] for item in peers],
                                 'peer_flags': [item['flags'] for item in peers],
                                 'peer_udp_limits': [item['udp_limit'] for item in peers],
                                 'late_peer_request': late,
                                 'direct_cache_state_observed': False})
                    require(not late, 'native negative-admission late peer work observed')
        finally:
            proc.terminate()
            try:
                proc.wait(4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(4)
    require(proc.returncode == 0, 'native negative-admission daemon shutdown failed')
    peer.close()
    return rows, proc.pid


def original_comparison(rows, original):
    return [{'scenario': row['scenario'], 'phase': row['phase'],
             'original': {'client_rcode': expected['rcode'],
                          'client_flags': struct.unpack_from('!H', bytes.fromhex(original['rows'][index]['client_response_hex']), 2)[0],
                          'soa_owner': expected['soa_owner'],
                          'soa_ttl': expected['soa_ttl'],
                          'soa_rdata': reference_soa_rdata(original['rows'][index]),
                          'ede': expected['ede'],
                          'peer_requests': expected['peer_requests'],
                          'peer_edns': [struct.unpack_from('!H', bytes.fromhex(peer['query_hex']), 10)[0] == 1
                                        for peer in original['rows'][index]['peer']],
                          'peer_flags': [struct.unpack_from('!H', bytes.fromhex(peer['query_hex']), 2)[0]
                                         for peer in original['rows'][index]['peer']],
                          'peer_udp_limits': [reference_udp_limit(peer)
                                              for peer in original['rows'][index]['peer']]},
             'rust': {'client_rcode': row['client']['rcode'],
                      'client_flags': row['client']['flags'],
                      'soa_owner': row['client']['soa_owner'],
                      'soa_ttl': row['client']['soa_ttl'],
                      'soa_rdata': row['client']['soa_rdata'],
                      'ede': [{key: value for key, value in option.items() if key != 'length'}
                              for option in row['client']['ede']],
                      'peer_requests': row['peer_requests'],
                      'peer_edns': row['peer_edns'],
                      'peer_flags': row['peer_flags'],
                      'peer_udp_limits': row['peer_udp_limits']}}
            for index, (row, expected) in enumerate(zip(rows, original['comparison'], strict=True))]


def reference_udp_limit(peer):
    additional = record_sections(bytes.fromhex(peer['query_hex']))[2]
    return additional[0].dns_class if additional else None


def reference_soa_rdata(row):
    wire = bytes.fromhex(row['client_response_hex'])
    soa = [record for record in record_sections(wire)[1] if record.kind == 6]
    return soa_rdata(wire, soa[0]) if soa else None


def validate_report(report, *, require_current=True):
    spec, original = fixture()
    source = report['provenance']
    commit = source['source_commit']
    require(report['case'] == spec['case'] and report['path'] == '--resolver-config/udp'
            and type(report['process_id']) is int and report['process_id'] > 0
            and len(report['rows']) == len(original['rows'])
            and source['input_sha256'] == sha(INPUT)
            and source['original_reference_sha256'] == sha(ORIGINAL)
            and source['rustc_version'].startswith('rustc 1.99.1 ')
            and set(source['source_sha256']) == set(SOURCES)
            and len(source['daemon_executable_sha256']) == 64
            and report['reference_comparison'] == original_comparison(report['rows'], original),
            'native negative-admission report identity or comparison differs')
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=ROOT, check=False, capture_output=True).returncode == 0,
            'native negative-admission source is not an ancestor')
    for path, digest in source['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'native negative-admission source digest differs: {path}')
    for index, row in enumerate(report['rows']):
        expected = original['rows'][index]
        require(row['scenario'] == expected['scenario'] and row['phase'] == expected['phase']
                and row['client']['id'] == spec['first_id'] + index
                and row['client']['rcode'] in (0, 2, 3, 5)
                and row['client']['answer_count'] == 0
                and row['peer_requests'] == len(row['peer_edns'])
                == len(row['peer_flags']) == len(row['peer_udp_limits'])
                and row['late_peer_request'] is False
                and row['direct_cache_state_observed'] is False,
                f'native negative-admission row {index} is malformed')


def compare_independent(first_path, second_path, *, require_current=True):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate_report(first, require_current=require_current)
    validate_report(second, require_current=require_current)

    def same(a, b):
        require(a['process_id'] != b['process_id'], 'native negative-admission daemon process reused')
        require({key: value for key, value in a.items() if key != 'process_id'}
                == {key: value for key, value in b.items() if key != 'process_id'},
                'native negative-admission normalized observations differ')

    same(first, second)
    for label, change in (
        (CONTROLS[0], lambda row: row['rows'][0]['client'].__setitem__(
            'rcode', (row['rows'][0]['client']['rcode'] + 1) % 16)),
        (CONTROLS[1], lambda row: row['rows'][1].__setitem__(
            'peer_requests', row['rows'][1]['peer_requests'] + 1)),
        (CONTROLS[2], lambda row: row['rows'][4]['client'].__setitem__('ede', [{'code': 1, 'text': 'changed', 'length': 9}])),
        (CONTROLS[4], lambda row: row['provenance'].__setitem__('daemon_executable_sha256', '0' * 64)),
        (CONTROLS[5], lambda row: row.__setitem__('process_id', first['process_id'])),
    ):
        altered = copy.deepcopy(second)
        change(altered)
        try:
            same(first, altered)
        except ValueError as error:
            require('observations differ' in str(error) or 'process reused' in str(error),
                    f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'native negative-admission control accepted: {label}')
    altered = copy.deepcopy(second)
    altered['provenance']['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        validate_report(altered)
    except ValueError as error:
        require('source digest differs' in str(error),
                f'{CONTROLS[3]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'native negative-admission control accepted: {CONTROLS[3]}')
    return {'case': first['case'], 'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'first_sha256': sha(first_path), 'second_sha256': sha(second_path),
            'process_ids': [first['process_id'], second['process_id']],
            'controls_rejected': list(CONTROLS)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', nargs='?')
    parser.add_argument('--check-sources', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--compare', nargs=2, type=Path)
    args = parser.parse_args()
    if args.check_sources:
        print(source_commit()[0])
        return
    if args.report:
        validate_report(json.loads(args.report.read_bytes()))
        print('Native negative-admission report verified offline.')
        return
    if args.compare:
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    require(args.daemon is not None and Path.cwd().resolve() == ROOT,
            'native negative-admission capture requires the repository root')
    isolated_namespace()
    binary = (ROOT / args.daemon).resolve()
    require(binary.is_file(), 'native negative-admission daemon missing')
    spec, original = fixture()
    root = ROOT / '.reference/native-negative-malformed-runs'
    root.mkdir(exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=root))
    try:
        rows, pid = capture(binary, folder, spec, original)
        commit, digests = source_commit()
        report = {'case': spec['case'], 'path': '--resolver-config/udp',
                  'process_id': pid, 'provenance': {
                      'source_commit': commit, 'source_sha256': digests,
                      'input_sha256': sha(INPUT), 'original_reference_sha256': sha(ORIGINAL),
                      'daemon_executable_sha256': sha(binary),
                      'rustc_version': subprocess.check_output(['rustc', '+1.99.1', '--version'],
                                                               text=True).strip()},
                  'rows': rows, 'reference_comparison': original_comparison(rows, original)}
        output = folder / 'comparison.json'
        output.write_text(json.dumps(report, indent=2) + '\n')
        validate_report(report)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(output)


if __name__ == '__main__':
    main()
