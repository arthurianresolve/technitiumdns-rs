#!/usr/bin/env python3
"""Replay S05-POS-EDE-ADMISSION synthetic original packets through tdnsd."""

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
from compare_resolver_positive_ede import (
    query, sections, typed_response, validate_report as validate_original,
)


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-positive-ede-inputs.json'
PACKETS = ROOT / 'evidence/s05/resolver-positive-ede-native-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-positive-ede-reference.json'
SOURCES = (
    'tools/reference/capture_native_positive_ede.sh',
    'tools/reference/replay_native_positive_ede.py',
    'tools/reference/compare_resolver_positive_ede.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'tools/reference/ResolverPositiveEde/Program.cs',
    'evidence/s05/resolver-positive-ede-inputs.json',
    'evidence/s05/resolver-positive-ede-native-inputs.json',
    'evidence/s05/resolver-positive-ede-reference.json',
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
    'daemon executable digest changed',
    'daemon process reused',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fixture():
    validate_original(ORIGINAL)
    spec = json.loads(INPUT.read_bytes())
    packets = json.loads(PACKETS.read_bytes())
    original = json.loads(ORIGINAL.read_bytes())
    require(packets['case'] == spec['case'] == original['case']
            and len(packets['client_query_sha256']) == 6
            and len(packets['peer_reply_body_sha256']) == 3,
            'positive-EDE pinned packet identity differs')
    return spec, packets, original


def source_commit():
    commit = os.environ.get('TDNS_POS_EDE_SOURCE_COMMIT') or subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'positive-EDE daemon source is uncommitted')
    digests = {name: sha(ROOT / name) for name in SOURCES}
    for path, value in digests.items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0 and digest(blob.stdout) == value,
                f'positive-EDE daemon source changed: {path}')
    return commit, digests


def require_namespace():
    parent = os.environ.get('TDNS_POS_EDE_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'positive-EDE daemon capture requires a distinct network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    routes6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({item['ifname'] for item in links} == {'lo'} and not routes and not routes6,
            'positive-EDE namespace has another interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


def wire_name(name):
    labels = name.rstrip('.').encode('ascii').split(b'.')
    require(all(0 < len(label) <= 63 for label in labels), 'positive-EDE name changed')
    return b''.join(bytes([len(label)]) + label for label in labels) + b'\0'


def client_query(spec, packets, index):
    name = spec['scenarios'][index // 2]['name']
    ident = spec['first_id'] + index
    question = wire_name(name) + struct.pack('!HH', 1, 1)
    opt = struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, 0)
    wire = struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + question + opt
    require(digest(wire) == packets['client_query_sha256'][index]
            and query(wire, name, ident, spec['udp_limit']),
            f'positive-EDE original client query {index} differs')
    return wire


def peer_query(wire, name, ident, limit):
    flags, (answers, authorities, additional) = sections(wire, name, ident, False)
    require(flags == 0x0100 and not answers and not authorities
            and len(additional) == 1,
            'positive-EDE native peer query differs')
    opt = additional[0]
    require(opt.owner == '' and opt.kind == 41 and opt.dns_class == limit
            and opt.ttl == 0x8000 and not opt.data,
            'positive-EDE native peer query DNSSEC OK differs')
    return True


def peer_reply(spec, packets, scenario_index, ident):
    scenario = spec['scenarios'][scenario_index]
    question = wire_name(scenario['name']) + struct.pack('!HH', 1, 1)
    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, spec['answer_ttl'], 4)
    answer += socket.inet_aton(spec['answer_address'])
    ede = {'none': b'', 'valid': b'\0\x0f\0\x02\0\0',
           'one_byte': b'\0\x0f\0\x01\0'}[scenario['ede']]
    opt = struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, len(ede)) + ede
    wire = struct.pack('!6H', ident, 0x8180, 1, 1, 0, 1) + question + answer + opt
    require(digest(wire[2:]) == packets['peer_reply_body_sha256'][scenario_index],
            f'positive-EDE original peer reply body {scenario_index} differs')
    return wire


def record_raw(folder, event, wire):
    with (folder / 'raw.jsonl').open('a') as output:
        output.write(json.dumps({'event': event, 'wire_hex': wire.hex()}) + '\n')


def read_ready(proc, label):
    line = proc.stdout.readline()
    require(line, f'positive-EDE daemon ended before {label} readiness')
    return line.strip()


def canonical(rows):
    result = copy.deepcopy(rows)
    for row in result:
        ttl = row['client']['answer_ttl']
        if ttl is not None and 28 <= ttl <= 30:
            row['client']['answer_ttl'] = 30
    return result


def reference_comparison(rows, original):
    return [{'scenario': row['scenario'], 'phase': row['phase'],
             'original_client': expected['client'],
             'original_peer_requests': expected['peer_requests'],
             'original_direct_cache_records': expected['cache_records'],
             'rust_client': row['client'],
             'rust_peer_requests': row['peer_requests'],
             'rust_direct_cache_state_observed': False}
            for row, expected in zip(rows, original['comparison'], strict=True)]


def capture(binary, folder, spec, packets, original):
    peer_addr = ('127.0.0.12', 8856)
    listener = ('127.0.0.1', 54060)
    require(spec['peer'] == f'{peer_addr[0]}:{peer_addr[1]}'
            and spec['listen'] == f'{listener[0]}:{listener[1]}',
            'positive-EDE fixed endpoints changed')
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.bind(peer_addr)
    peer.settimeout(4)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as observer:
        observer.bind(('127.0.0.1', 0))
        observer.sendto(b's05pos', peer_addr)
        marker, sender = peer.recvfrom(128)
        require(marker == b's05pos' and sender == observer.getsockname(),
                'positive-EDE peer observer control failed')
    config = {'views': [{'clients': '127.0.0.1/32', 'default': {
        'mode': 'udp', 'address': spec['peer'], 'validate': False, 'source': '127.0.0.1'}}],
        'limits': {'client_ms': spec['client_timeout_ms'],
                   'worker_ms': spec['forwarder_timeout_ms'], 'failure_secs': 10}}
    config_path = folder / 'resolver.json'
    config_path.write_text(json.dumps(config))
    command = [str(binary), '--admin-listen', '127.0.0.1:0', '--dns-listen', spec['listen'],
               '--resolver-config', str(config_path)]
    rows = []
    with (folder / 'daemon.stderr').open('w') as error_log:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=error_log,
                                text=True)
        try:
            require(read_ready(proc, 'admin').startswith('admin listening on '),
                    'positive-EDE admin readiness differs')
            require(read_ready(proc, 'DNS') == f'DNS listening on {spec["listen"]}',
                    'positive-EDE DNS readiness differs')
            for index in range(2 * len(spec['scenarios'])):
                scenario = spec['scenarios'][index // 2]
                phase = 'cold' if index % 2 == 0 else 'warm'
                name = scenario['name']
                request = client_query(spec, packets, index)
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
                            peer_id = struct.unpack_from('!H', upstream)[0]
                            require(source[0] == '127.0.0.1' and 0 < source[1] <= 65535
                                    and len(peers) < 3,
                                    'positive-EDE unexpected peer source or count')
                            record_raw(folder, f'{scenario["id"]}/{phase}/peer_query', upstream)
                            peer_edns = peer_query(upstream, name, peer_id, spec['udp_limit'])
                            injected = peer_reply(spec, packets, index // 2, peer_id)
                            record_raw(folder, f'{scenario["id"]}/{phase}/peer_reply', injected)
                            peer.sendto(injected, source)
                            peers.append({'query_edns': peer_edns,
                                          'injected_ede': scenario['ede']})
                        if client in ready:
                            response = client.recv(4096)
                    require(response is not None,
                            f'positive-EDE native client timed out: {scenario["id"]}/{phase}')
                    record_raw(folder, f'{scenario["id"]}/{phase}/client_reply', response)
                    typed = typed_response(response, name, spec['first_id'] + index, spec)
                    late = bool(select.select([peer], [], [], spec['observation_ms'] / 1000)[0])
                    rows.append({'scenario': scenario['id'], 'phase': phase,
                                 'client': typed, 'peer_requests': len(peers), 'peer': peers,
                                 'late_peer_request': late,
                                 'direct_cache_state_observed': False})
                    require(not late, 'positive-EDE native late peer work observed')
        finally:
            proc.terminate()
            try:
                proc.wait(4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(4)
    require(proc.returncode == 0, 'positive-EDE native daemon shutdown failed')
    peer.close()
    return canonical(rows), proc.pid


def validate_report(report, *, require_current=True):
    spec, packets, original = fixture()
    source = report['provenance']
    commit = source['source_commit']
    require(report['case'] == spec['case'] and report['path'] == '--resolver-config/udp'
            and type(report['process_id']) is int and report['process_id'] > 0
            and len(report['rows']) == 6
            and source['input_sha256'] == sha(INPUT)
            and source['packet_digest_sha256'] == sha(PACKETS)
            and source['original_reference_sha256'] == sha(ORIGINAL)
            and source['rustc_version'].startswith('rustc 1.99.1 ')
            and set(source['source_sha256']) == set(SOURCES)
            and len(source['daemon_executable_sha256']) == 64
            and report['reference_comparison'] == reference_comparison(report['rows'], original),
            'positive-EDE daemon report identity or comparison differs')
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=ROOT, check=False, capture_output=True).returncode == 0,
            'positive-EDE daemon source is not an ancestor')
    for path, value in source['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0 and digest(blob.stdout) == value
                and (not require_current or sha(ROOT / path) == value),
                f'positive-EDE daemon source digest differs: {path}')
    for index, row in enumerate(report['rows']):
        scenario = spec['scenarios'][index // 2]
        require(row['scenario'] == scenario['id']
                and row['phase'] == ('cold' if index % 2 == 0 else 'warm')
                and row['client']['id'] == spec['first_id'] + index
                and row['client']['rcode'] in (0, 2, 3, 5)
                and row['peer_requests'] == len(row['peer'])
                and row['late_peer_request'] is False
                and row['direct_cache_state_observed'] is False,
                f'positive-EDE daemon row {index} malformed')


def compare_independent(first_path, second_path, *, require_current=True):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate_report(first, require_current=require_current)
    validate_report(second, require_current=require_current)

    def same(a, b):
        require(a['process_id'] != b['process_id'], 'positive-EDE daemon process reused')
        require({key: value for key, value in a.items() if key != 'process_id'}
                == {key: value for key, value in b.items() if key != 'process_id'},
                'positive-EDE independent normalized observations differ')

    same(first, second)
    for label, change in (
        (CONTROLS[0], lambda row: row['rows'][0]['client'].__setitem__('rcode', 2)),
        (CONTROLS[1], lambda row: row['rows'][1].__setitem__('peer_requests', 1)),
        (CONTROLS[2], lambda row: row['rows'][2]['client'].__setitem__('ede', [])),
        (CONTROLS[4], lambda row: row['provenance'].__setitem__(
            'daemon_executable_sha256', '0' * 64)),
        (CONTROLS[5], lambda row: row.__setitem__('process_id', first['process_id'])),
    ):
        changed = copy.deepcopy(second)
        change(changed)
        try:
            same(first, changed)
        except ValueError as error:
            require('observations differ' in str(error) or 'process reused' in str(error),
                    f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'positive-EDE control accepted: {label}')
    changed = copy.deepcopy(second)
    changed['provenance']['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        validate_report(changed)
    except ValueError as error:
        require('source digest differs' in str(error),
                f'{CONTROLS[3]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'positive-EDE control accepted: {CONTROLS[3]}')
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
        print('Positive-EDE native daemon report verified offline.')
        return
    if args.compare:
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    require(args.daemon is not None and Path.cwd().resolve() == ROOT,
            'positive-EDE capture requires tdnsd and the repository root')
    require_namespace()
    binary = (ROOT / args.daemon).resolve()
    require(binary.is_file(), 'positive-EDE daemon executable missing')
    spec, packets, original = fixture()
    run_root = ROOT / '.reference/native-positive-ede-runs'
    run_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=run_root))
    try:
        rows, pid = capture(binary, folder, spec, packets, original)
        commit, digests = source_commit()
        report = {'case': spec['case'], 'path': '--resolver-config/udp',
                  'process_id': pid, 'provenance': {
                      'source_commit': commit, 'source_sha256': digests,
                      'input_sha256': sha(INPUT), 'packet_digest_sha256': sha(PACKETS),
                      'original_reference_sha256': sha(ORIGINAL),
                      'daemon_executable_sha256': sha(binary),
                      'rustc_version': subprocess.check_output(
                          ['rustc', '+1.99.1', '--version'], text=True).strip()},
                  'rows': rows, 'reference_comparison': reference_comparison(rows, original)}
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
