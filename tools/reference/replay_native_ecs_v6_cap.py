#!/usr/bin/env python3
"""Replay the frozen S05-ECS-001 IPv6 source-cap case through a native route.

The capture runs only in a fresh loopback-only network namespace. Raw DNS wire
stays under ignored .reference/native-ecs-v6-cap-runs/. The committed report
contains typed observations and source provenance, not raw packets.
"""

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
from compare_resolver_ecs_v6_cap_wire import validate_reference
from compare_resolver_ecs_wire import question_wire
from policy_report_wire import record_sections
from replay_resolver_service import daemon, target


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-ecs-v6-cap-wire-inputs.json'
REFERENCE = ROOT / 'evidence/s05/resolver-ecs-v6-cap-wire-reference.json'
PEER = ('127.0.0.11', 53011)
SOURCES = (
    'tools/reference/capture_native_ecs_v6_cap.sh',
    'tools/reference/replay_native_ecs_v6_cap.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_ecs_v6_cap_wire.py',
    'tools/reference/compare_resolver_ecs_cap_wire.py',
    'tools/reference/compare_resolver_ecs.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/diagnostics.rs',
    'crates/tdns-resolver/src/config.rs',
    'crates/tdns-resolver/src/lib.rs',
    'crates/tdns-resolver/src/reply.rs',
    'crates/tdns-cache/src/ecs_cache.rs',
    'crates/tdns-cache/src/lib.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/main.rs',
    'crates/tdns-wire/src/datagram.rs',
    'crates/tdns-wire/src/datagram/ecs_wire.rs',
    'Cargo.toml',
    'Cargo.lock',
)
HISTORICAL_SOURCES = SOURCES
SOURCES = HISTORICAL_SOURCES + (
    'crates/tdns-resolver/src/backend/udp.rs',
    'crates/tdns-resolver/src/backend/child.rs',
    'crates/tdns-wire/src/datagram/policy.rs',
    'crates/tdns-resolver/Cargo.toml',
    'crates/tdns-cache/Cargo.toml',
    'crates/tdns-wire/Cargo.toml',
    'crates/tdnsd/Cargo.toml',
)
CONTROLS = (
    'warm ECS scope changed',
    'peer ECS source changed',
    'warm peer work introduced',
    'client A answer changed',
    'peer observer missing',
    'daemon executable digest changed',
    'daemon process reused',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture():
    raw = INPUT.read_bytes()
    inputs = json.loads(raw)
    reference = json.loads(REFERENCE.read_bytes())
    validate_reference(reference, inputs, raw)
    require(inputs['case'] == 'S05-ECS-001'
            and inputs['name'] == 'ecs-v6-cap.lab.example.com'
            and inputs['max_source'] == 56
            and inputs['client_source'] == 64
            and inputs['peer_scope'] == 128,
            'native IPv6 source-cap fixture identity differs')
    return inputs, reference


def require_isolated_namespace():
    parent = os.environ.get('TDNS_ECS_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'run only in a network namespace distinct from TDNS_ECS_PARENT_NETNS')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    v6_routes = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({link['ifname'] for link in links} == {'lo'} and not routes and not v6_routes,
            'native IPv6 source-cap namespace has another interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


def packet_ecs(wire, inputs, label, *, dnssec_ok=False):
    _answers, _authorities, additionals = record_sections(wire)
    require(len(additionals) == 1, f'{label} OPT count differs')
    opt, = additionals
    require(opt.owner == '' and opt.kind == 41
            and opt.dns_class == inputs['udp_limit']
            and opt.ttl == (0x8000 if dnssec_ok else 0),
            f'{label} OPT header differs')
    data = opt.data
    require(len(data) >= 8, f'{label} ECS option missing or truncated')
    code, length, family, source, scope = struct.unpack_from('!HHHBB', data)
    address_bytes = data[8:]
    require(code == 8 and family == 2 and source <= 128 and scope <= 128
            and length == 4 + len(address_bytes)
            and len(address_bytes) == (source + 7) // 8,
            f'{label} ECS option shape differs')
    address = ipaddress.IPv6Address(address_bytes + bytes(16 - len(address_bytes)))
    require(address == ipaddress.ip_network((address, source), strict=False).network_address,
            f'{label} ECS host bits differ')
    return {'family': family, 'source': source, 'scope': scope, 'address': str(address)}


def inspect_peer_query(wire, inputs):
    require(len(wire) >= 12, 'native IPv6 peer query truncated')
    ident, flags, questions, answers, authorities, additionals = struct.unpack_from('!6H', wire)
    question = question_wire(inputs['name'])
    require((flags, questions, answers, authorities, additionals) == (0x0100, 1, 0, 0, 1)
            and wire[12:12 + len(question)] == question,
            'native IPv6 peer query header or question differs')
    ecs = packet_ecs(wire, inputs, 'native IPv6 peer query', dnssec_ok=True)
    require(ecs is not None, 'native IPv6 peer query ECS missing')
    return ident, ecs


def inspect_client_reply(wire, inputs, ident):
    require(len(wire) >= 12, 'native IPv6 client reply truncated')
    actual_id, flags, questions, answers, authorities, additionals = struct.unpack_from('!6H', wire)
    question = question_wire(inputs['name'])
    require(actual_id == ident and (flags, questions, answers, authorities, additionals)
            == (0x8180, 1, 1, 0, 1)
            and wire[12:12 + len(question)] == question,
            'native IPv6 client reply header or question differs')
    records, negative, _opt = record_sections(wire)
    require(len(records) == 1 and not negative
            and records[0].owner == inputs['name']
            and records[0].kind == 1 and records[0].dns_class == 1
            and len(records[0].data) == 4,
            'native IPv6 client A answer shape differs')
    return {'id': ident, 'answer': str(ipaddress.ip_address(records[0].data)),
            'ttl': records[0].ttl, 'ecs': packet_ecs(wire, inputs, 'native IPv6 client reply')}


def exchange(client, peer, query, inputs, reference, trace):
    ident = struct.unpack_from('!H', query)[0]
    trace('client_query', query)
    client.send(query)
    peers = []
    deadline = time.monotonic() + 5
    while True:
        remaining = deadline - time.monotonic()
        require(remaining > 0, 'native IPv6 source-cap client timed out')
        ready, _, _ = select.select([peer, client], [], [], remaining)
        require(ready, 'native IPv6 source-cap peer or client timed out')
        if peer in ready:
            wire, remote = peer.recvfrom(4096)
            trace('peer_query', wire)
            require(len(peers) < 8 and remote[0] == '127.0.0.1',
                    'native IPv6 source-cap peer work unbounded or non-loopback')
            peer_id, outbound_ecs = inspect_peer_query(wire, inputs)
            frozen = bytes.fromhex(reference['trial']['peers'][0]['response_hex'])
            response = struct.pack('!H', peer_id) + frozen[2:]
            trace('peer_response', response)
            peer.sendto(response, remote)
            peers.append({'query_ecs': outbound_ecs,
                          'response_ecs': packet_ecs(response, inputs, 'native IPv6 peer response'),
                          'query_hex': wire.hex(), 'response_hex': response.hex()})
        if client in ready:
            wire = client.recv(4096)
            trace('client_reply', wire)
            return inspect_client_reply(wire, inputs, ident), peers, wire.hex()


def capture(folder, inputs, reference):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(PEER)
        peer.settimeout(4)
        route = target(peer, '127.0.0.1')
        route['ecs'] = True
        processes = []
        traces = folder / 'wire.jsonl'

        def trace(kind, wire):
            with traces.open('a') as output:
                output.write(json.dumps({'event': kind, 'wire_hex': wire.hex()}) + '\n')

        with daemon(peer, views=[{'clients': '0.0.0.0/0', 'default': route}],
                    processes=processes, max_ecs_v4=24, max_ecs_v6=inputs['max_source']) as (client, _):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as observer:
                observer.bind(('127.0.0.1', 0))
                marker = b'ecs-v6-cap'
                observer.sendto(marker, PEER)
                observed, source = peer.recvfrom(32)
                require(observed == marker and source == observer.getsockname(),
                        'native IPv6 source-cap peer observer control failed')
            exchanges = []
            for phase in ('cold', 'warm'):
                query = bytes.fromhex(reference['trial'][phase]['query_hex'])
                reply, peers, reply_hex = exchange(client, peer, query, inputs, reference, trace)
                exchanges.append({'phase': phase, 'reply': reply,
                                  'query_hex': query.hex(), 'reply_hex': reply_hex,
                                  'peers': peers})
            late, _, _ = select.select([peer], [], [], inputs['observation_ms'] / 1000)
            late_wire = peer.recvfrom(4096)[0].hex() if late else None
            if late_wire is not None:
                trace('late_peer_query', bytes.fromhex(late_wire))
        require(len(processes) == 1, 'native IPv6 daemon process observer missing')
    (folder / 'raw.json').write_text(json.dumps({
        'process': processes[0].pid, 'exchanges': exchanges,
        'late_peer_query_hex': late_wire,
    }, indent=2) + '\n')
    return {
        'cold': exchanges[0]['reply'], 'warm': exchanges[1]['reply'],
        'peer_requests': [len(row['peers']) for row in exchanges],
        'peer_query_ecs': exchanges[0]['peers'][0]['query_ecs'] if exchanges[0]['peers'] else None,
        'peer_response_ecs': exchanges[0]['peers'][0]['response_ecs'] if exchanges[0]['peers'] else None,
        'late_peer_request': late_wire is not None,
        'peer_observer_control': True,
        'cache_record_observed': False,
    }, processes[0].pid


def compare_to_original(result, reference):
    original = reference['comparison']
    differences = {}
    for phase in ('cold', 'warm'):
        for field in ('answer', 'source', 'scope'):
            actual = (result[phase]['ecs'].get(field) if result[phase]['ecs'] is not None
                      else None) if field != 'answer' else result[phase]['answer']
            expected = original[phase][field]
            if actual != expected:
                differences[f'{phase}.{field}'] = {'original': expected, 'rust': actual}
    if result['peer_requests'] != [original['peer_requests'], 0]:
        differences['peer_requests'] = {
            'original': [original['peer_requests'], 0], 'rust': result['peer_requests']}
    return {'differences': differences, 'rust_cache_record_ecs': 'not observed in daemon'}


def validate_candidate(result, inputs):
    address = ipaddress.ip_address(inputs['client_address'])
    source = ipaddress.ip_network((address, inputs['max_source']), strict=False).network_address
    client_ecs = {'family': 2, 'source': 64, 'scope': 128, 'address': str(address)}
    peer_query = {'family': 2, 'source': 56, 'scope': 0, 'address': str(source)}
    peer_response = dict(peer_query, scope=128)
    require(result['cold']['ecs'] == client_ecs and result['warm']['ecs'] == client_ecs,
            'native IPv6 client source or reported scope differs')
    require(result['peer_query_ecs'] == peer_query
            and result['peer_response_ecs'] == peer_response,
            'native IPv6 peer ECS source or scope differs')
    require(result['peer_requests'] == [1, 0] and result['late_peer_request'] is False,
            'native IPv6 cold/warm peer work differs')
    for phase, ident in (('cold', inputs['first_id']), ('warm', inputs['first_id'] + 1)):
        row = result[phase]
        require(row['id'] == ident and row['answer'] == inputs['answer']
                and type(row['ttl']) is int and 0 < row['ttl'] <= inputs['ttl'],
                f'native IPv6 {phase} A answer, ID or TTL differs')
    require(result['peer_observer_control'] is True
            and result['cache_record_observed'] is False,
            'native IPv6 observer status differs')


def negative_controls(result, inputs):
    mutations = (
        (lambda row: row['warm']['ecs'].__setitem__('scope', 56), 'client source or reported scope'),
        (lambda row: row['peer_query_ecs'].__setitem__('source', 55), 'peer ECS source or scope'),
        (lambda row: row['peer_requests'].__setitem__(1, 1), 'cold/warm peer work'),
        (lambda row: row['cold'].__setitem__('answer', '192.0.2.99'), 'A answer, ID or TTL'),
        (lambda row: row.__setitem__('peer_observer_control', False), 'observer status'),
    )
    for label, (change, reason) in zip(CONTROLS[:5], mutations, strict=True):
        bad = copy.deepcopy(result)
        change(bad)
        try:
            validate_candidate(bad, inputs)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'negative control accepted: {label}')


def provenance(daemon_path):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    digests = {name: sha(ROOT / name) for name in SOURCES}
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    return {'source_commit': commit, 'source_committed': not dirty,
            'source_sha256': digests, 'daemon_executable_sha256': sha(daemon_path),
            'rustc_version': subprocess.check_output(['rustc', '+1.99.1', '--version'],
                                                    text=True).strip(),
            'input_sha256': sha(INPUT), 'original_reference_sha256': sha(REFERENCE)}


def check_committed_sources():
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'native IPv6 source-cap replay source uncommitted')
    for path in SOURCES:
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'],
                              cwd=ROOT, check=False, capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == sha(ROOT / path),
                f'native IPv6 source-cap replay source not committed: {path}')
    return commit


def validate_report(report, *, require_current=True):
    inputs, reference = fixture()
    build = report['provenance']
    require(report['case'] == inputs['case']
            and report['path'] == '--resolver-config/udp'
            and build['source_committed'] is True
            and build['input_sha256'] == sha(INPUT)
            and build['original_reference_sha256'] == sha(REFERENCE)
            and build['rustc_version'].startswith('rustc 1.99.1 ')
            and len(build['source_commit']) == 40
            and subprocess.run(['git', 'merge-base', '--is-ancestor',
                                build['source_commit'], 'HEAD'], cwd=ROOT,
                               check=False, capture_output=True).returncode == 0
            and len(build['daemon_executable_sha256']) == 64
            and bytes.fromhex(build['daemon_executable_sha256'])
            and (set(build['source_sha256']) == set(SOURCES) if require_current else
                 set(build['source_sha256']) in (set(HISTORICAL_SOURCES), set(SOURCES))),
            'native IPv6 source-cap candidate provenance differs')
    for path, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f"{build['source_commit']}:{path}"],
                              cwd=ROOT, check=False, capture_output=True)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'native IPv6 source-cap candidate source changed: {path}')
    require(len(report['process_ids']) == 1
            and type(report['process_ids'][0]) is int and report['process_ids'][0] > 0,
            'native IPv6 source-cap daemon process differs')
    validate_candidate(report['result'], inputs)
    negative_controls(report['result'], inputs)
    require(report['reference_comparison'] == compare_to_original(report['result'], reference)
            and report['controls_rejected'] == list(CONTROLS),
            'native IPv6 source-cap comparison or controls differ')


def compare_independent(first_path, second_path, *, require_current=True):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate_report(first, require_current=require_current)
    validate_report(second, require_current=require_current)
    compare_pair(first, second)
    bad = copy.deepcopy(second)
    bad['provenance']['daemon_executable_sha256'] = '0' * 64
    try:
        compare_pair(first, bad)
    except ValueError as error:
        require('daemon executable digest differs' in str(error),
                f'{CONTROLS[-2]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'negative control accepted: {CONTROLS[-2]}')
    bad = copy.deepcopy(second)
    bad['process_ids'] = first['process_ids']
    try:
        compare_pair(first, bad)
    except ValueError as error:
        require('process reused' in str(error),
                f'{CONTROLS[-1]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'negative control accepted: {CONTROLS[-1]}')
    return {'case': first['case'], 'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'first_report': str(first_path), 'first_sha256': sha(first_path),
            'second_report': str(second_path), 'second_sha256': sha(second_path),
            'process_ids': first['process_ids'] + second['process_ids'],
            'controls_rejected': list(CONTROLS)}


def compare_pair(first, second):
    require(first['process_ids'][0] != second['process_ids'][0],
            'native IPv6 source-cap daemon process reused')
    require(first['provenance']['daemon_executable_sha256']
            == second['provenance']['daemon_executable_sha256'],
            'native IPv6 source-cap daemon executable digest differs')
    require({key: value for key, value in first.items() if key != 'process_ids'}
            == {key: value for key, value in second.items() if key != 'process_ids'},
            'native IPv6 source-cap independent observations differ')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', nargs='?', help='tdnsd executable for an isolated capture')
    parser.add_argument('--report', type=Path, help='validate a committed normalized report')
    parser.add_argument('--historical-report', type=Path,
                        help='validate older committed source blobs without current freshness')
    parser.add_argument('--compare', nargs=2, type=Path, metavar=('FIRST', 'SECOND'))
    parser.add_argument('--check-sources', action='store_true')
    args = parser.parse_args()
    if args.check_sources:
        require(args.daemon is None and args.report is None and args.historical_report is None
                and args.compare is None,
                'source check does not capture')
        print(check_committed_sources())
        return
    if args.compare:
        require(args.daemon is None and args.report is None and args.historical_report is None,
                'comparison does not capture')
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    if args.report:
        require(args.daemon is None and args.historical_report is None,
                'offline report check does not capture')
        validate_report(json.loads(args.report.read_bytes()))
        print('Committed native IPv6 source-cap candidate evidence verified offline.')
        return
    if args.historical_report:
        require(args.daemon is None, 'historical report check does not capture')
        validate_report(json.loads(args.historical_report.read_bytes()), require_current=False)
        print('Historical native IPv6 source-cap candidate source blobs verified offline.')
        return
    require(args.daemon is not None and Path.cwd().resolve() == ROOT,
            'capture from repository root with tdnsd executable')
    require_isolated_namespace()
    daemon_path = (ROOT / args.daemon).resolve()
    require(daemon_path.is_file(), 'tdnsd executable missing')
    inputs, reference = fixture()
    run_root = ROOT / '.reference/native-ecs-v6-cap-runs'
    run_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=run_root))
    try:
        result, process = capture(folder, inputs, reference)
        report = {'case': inputs['case'], 'path': '--resolver-config/udp',
                  'provenance': provenance(daemon_path), 'process_ids': [process],
                  'result': result, 'reference_comparison': compare_to_original(result, reference),
                  'controls_rejected': []}
        (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
        validate_candidate(result, inputs)
        negative_controls(result, inputs)
        report['controls_rejected'] = list(CONTROLS)
        (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
        if report['provenance']['source_committed']:
            validate_report(report)
        else:
            print('provisional native IPv6 report: replay source uncommitted', file=sys.stderr)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
