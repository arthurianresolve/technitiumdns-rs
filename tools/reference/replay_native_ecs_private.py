#!/usr/bin/env python3
"""Capture S05-ECS-001 on the native Rust daemon in a disposable network namespace.

Run from the repository root after building tdnsd with Rust 1.99.1:
  TDNS_ECS_PARENT_NETNS="$(readlink /proc/self/ns/net)" \
      unshare --user --map-root-user --net -- python3 -B \
      tools/reference/replay_native_ecs_private.py target/debug/tdnsd

Validate a reviewed, source-committed normalized report without .NET or a DNS daemon:
  python3 -B tools/reference/replay_native_ecs_private.py --report REPORT.json

Raw wire and failures stay in ignored .reference/native-ecs-private-runs/.
Only a reviewed, normalized comparison should be copied to evidence/s05/.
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
from compare_resolver_ecs_private import validate_report as validate_original
from compare_resolver_ecs_wire import ecs_option, question_wire
from policy_report_wire import read_name, record_sections
from replay_resolver_service import daemon, target


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-ecs-private-source-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-ecs-private-source-reference.json'
PEER = ('127.0.0.11', 53011)
SOURCES = (
    'tools/reference/capture_native_ecs_private.sh',
    'tools/reference/replay_native_ecs_private.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_ecs_private.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/policy_report_wire.py',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/child.rs',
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
    'crates/tdns-wire/src/datagram/policy.rs',
    'Cargo.toml',
    'crates/tdns-cache/Cargo.toml',
    'crates/tdns-resolver/Cargo.toml',
    'crates/tdns-wire/Cargo.toml',
    'crates/tdnsd/Cargo.toml',
    'Cargo.lock',
)
HISTORICAL_SOURCES = SOURCES
SOURCES = HISTORICAL_SOURCES + ('crates/tdns-resolver/src/backend/udp.rs',)
CONTROLS = (
    'explicit-private warm ECS omitted',
    'special-use socket ECS disclosed upstream',
    'warm peer work introduced',
    'client OPT removed',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_isolated_namespace():
    parent = os.environ.get('TDNS_ECS_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'run only in a network namespace distinct from TDNS_ECS_PARENT_NETNS')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    v6_routes = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({link['ifname'] for link in links} == {'lo'} and not routes and not v6_routes,
            'isolated network namespace has another interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)
    for source in ('192.0.2.31', '192.0.2.32'):
        subprocess.run(['ip', 'address', 'add', source + '/32', 'dev', 'lo'],
                       check=True, capture_output=True)


def parse_ecs_option(data):
    offset = 0
    found = None
    while offset < len(data):
        require(offset + 4 <= len(data), 'truncated EDNS option header')
        code, size = struct.unpack_from('!HH', data, offset)
        offset += 4
        value = data[offset:offset + size]
        require(len(value) == size, 'truncated EDNS option data')
        offset += size
        if code != 8:
            continue
        require(found is None and size >= 4, 'duplicate or short ECS option')
        family, source, scope = struct.unpack_from('!HBB', value)
        require(family in (1, 2), 'unsupported ECS family')
        limit = 32 if family == 1 else 128
        require(source <= limit and scope <= limit
                and len(value[4:]) == (source + 7) // 8, 'invalid ECS prefix')
        width = 4 if family == 1 else 16
        address = ipaddress.ip_address(value[4:] + bytes(width - len(value[4:])))
        require(int(address) == int(ipaddress.ip_network((address, source), strict=False).network_address),
                'nonzero ECS host bits')
        found = {'family': family, 'source': source, 'scope': scope,
                 'address': str(address)}
    return found


def opt_data(packet, spec, label, *, dnssec_ok=False):
    _answers, _authorities, additionals = record_sections(packet)
    require(len(additionals) == 1, f'{label} OPT count differs')
    opt, = additionals
    require(opt.owner == '' and opt.kind == 41 and opt.dns_class == spec['udp_limit']
            and opt.ttl == (0x8000 if dnssec_ok else 0),
            f'{label} OPT header differs')
    return opt.data


def packet_ecs(packet, spec, label, *, dnssec_ok=False):
    return parse_ecs_option(opt_data(packet, spec, label, dnssec_ok=dnssec_ok))


def native_peer_query_without_do(raw, spec, *, expected_do=True):
    """Normalize only a current candidate's DO bit for the frozen checker."""
    wire = bytearray(bytes.fromhex(raw))
    opt_offset = 12 + len(question_wire(spec['name']))
    require(len(wire) >= opt_offset + 11
            and wire[opt_offset:opt_offset + 5] ==
            struct.pack('!BHH', 0, 41, spec['udp_limit'])
            and wire[opt_offset + 5:opt_offset + 9] ==
            (b'\0\0\x80\0' if expected_do else b'\0' * 4),
            'native peer query DNSSEC OK differs')
    wire[opt_offset + 5:opt_offset + 9] = b'\0' * 4
    return wire.hex()


def ecs_text(ecs):
    return None if ecs is None else f"{ecs['address']}/{ecs['source']}"


def query(spec, scenario, ident):
    option = b''
    if scenario['client_ecs'] is not None:
        option = ecs_option(ipaddress.ip_address(scenario['client_ecs']['address']),
                            scenario['client_ecs']['source'], 0)
    return (struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1)
            + question_wire(spec['name'])
            + struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, len(option)) + option)


def peer_reply(request, spec):
    ident, flags, questions, answers, authorities, additionals = struct.unpack_from('!6H', request)
    name, end = read_name(request, 12)
    require((flags, questions, answers, authorities, additionals) == (0x0100, 1, 0, 0, 1)
            and name == spec['name'] and request[end:end + 4] == b'\0\1\0\1',
            'native peer query differs from pinned A question')
    request_opt = opt_data(request, spec, 'peer query', dnssec_ok=True)
    sent = parse_ecs_option(request_opt)
    require(request_opt == (b'' if sent is None else
            ecs_option(ipaddress.ip_address(sent['address']), sent['source'], sent['scope'])),
            'peer query ECS option bytes differ')
    option = b''
    if sent is not None:
        option = ecs_option(ipaddress.ip_address(sent['address']),
                            sent['source'], sent['source'])
    question = request[12:end + 4]
    answer = (b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, spec['ttl'], 4)
              + ipaddress.ip_address(spec['answer']).packed)
    response = (struct.pack('!6H', ident, 0x8180, 1, 1, 0, 1) + question + answer
                + struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, len(option)) + option)
    require(opt_data(response, spec, 'peer response') == option,
            'peer response ECS option bytes differ')
    return response, sent, request_opt.hex(), option.hex()


def inspect_client_reply(reply, spec, ident):
    observed_id, flags, questions, answers_count, authorities_count, additional_count = struct.unpack_from('!6H', reply)
    name, end = read_name(reply, 12)
    require(observed_id == ident
            and (flags, questions, answers_count, authorities_count, additional_count)
            == (0x8180, 1, 1, 0, 1)
            and name == spec['name'] and reply[end:end + 4] == b'\0\1\0\1',
            'native client reply ID or question differs')
    answers, _authorities, _additionals = record_sections(reply)
    require(len(answers) == 1 and answers[0].owner == spec['name']
            and answers[0].kind == 1 and answers[0].dns_class == 1
            and len(answers[0].data) == 4,
            'native client A answer shape differs')
    option = opt_data(reply, spec, 'client reply')
    ecs = parse_ecs_option(option)
    require(option == (b'' if ecs is None else
            ecs_option(ipaddress.ip_address(ecs['address']), ecs['source'], ecs['scope'])),
            'client reply ECS option bytes differ')
    return {'rcode': flags & 0xf, 'flags': flags,
            'answer': str(ipaddress.ip_address(answers[0].data)),
            'ttl': answers[0].ttl, 'ecs': ecs, 'opt_data_hex': option.hex()}


def exchange(client, peer, packet, spec, ident, trace):
    trace('client_query', packet)
    client.send(packet)
    peers = []
    end = time.monotonic() + 5
    while True:
        timeout = end - time.monotonic()
        require(timeout > 0, 'native ECS client timed out')
        ready, _, _ = select.select([peer, client], [], [], timeout)
        require(ready, 'native ECS client or peer timed out')
        if peer in ready:
            wire, remote = peer.recvfrom(4096)
            trace('peer_query', wire)
            require(len(peers) < 8 and remote[0] == '127.0.0.1',
                    'unbounded or non-loopback peer request')
            response, ecs, query_opt_hex, response_opt_hex = peer_reply(wire, spec)
            trace('peer_response', response)
            peer.sendto(response, remote)
            peers.append({'query_hex': wire.hex(), 'response_hex': response.hex(),
                          'query_ecs': ecs, 'response_ecs': packet_ecs(response, spec, 'peer response'),
                          'query_opt_data_hex': query_opt_hex,
                          'response_opt_data_hex': response_opt_hex,
                          'source_ip': remote[0]})
        if client in ready:
            reply = client.recv(4096)
            trace('client_reply', reply)
            return inspect_client_reply(reply, spec, ident), peers, reply.hex()


def capture_scenario(spec, scenario, folder):
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.bind(PEER)
    peer.settimeout(4)
    trace_path = folder / f"{scenario['name']}.jsonl"
    def trace(kind, wire):
        with trace_path.open('a') as output:
            output.write(json.dumps({'event': kind, 'wire_hex': wire.hex()}) + '\n')
    processes = []
    route = target(peer, '127.0.0.1')
    route['ecs'] = True
    try:
        with daemon(peer, views=[{'clients': '0.0.0.0/0', 'default': route}],
                    processes=processes, max_ecs_v4=spec['max_source'],
                    max_ecs_v6=56) as (_unused, listener):
            marker = b's5p'
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
                control.bind(('127.0.0.1', 0))
                control.sendto(marker, PEER)
                check, source = peer.recvfrom(32)
                require(check == marker and source == control.getsockname(),
                        'native peer observer positive control failed')
            clients = []
            raw = []
            try:
                for index, source in enumerate(scenario['client_sources']):
                    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    client.bind((source, 0))
                    client.connect(listener)
                    clients.append(client)
                    ident = spec['first_id'] + index
                    request = query(spec, scenario, ident)
                    reply, peers, reply_hex = exchange(client, peer, request, spec, ident, trace)
                    raw.append({'source': client.getsockname()[0],
                                'query_hex': request.hex(), 'reply_hex': reply_hex,
                                'reply': reply, 'peers': peers})
                ready, _, _ = select.select([peer], [], [], spec['observation_ms'] / 1000)
                late = bool(ready)
                late_wire = peer.recvfrom(4096)[0].hex() if late else None
                if late_wire is not None:
                    trace('late_peer_query', bytes.fromhex(late_wire))
            finally:
                for client in clients:
                    client.close()
    finally:
        peer.close()
    require(len(processes) == 1, 'native daemon process observer missing')
    result = {
        'scenario': scenario['name'],
        'client_sources': [row['source'] for row in raw],
        'client_query_ecs': (None if scenario['client_ecs'] is None else
                             f"{scenario['client_ecs']['address']}/{scenario['client_ecs']['source']}"),
        'peer_query_ecs': ecs_text(raw[0]['peers'][0]['query_ecs']) if raw[0]['peers'] else None,
        'peer_response_ecs': ecs_text(raw[0]['peers'][0]['response_ecs']) if raw[0]['peers'] else None,
        'peer_query_opt_data_hex': raw[0]['peers'][0]['query_opt_data_hex'] if raw[0]['peers'] else None,
        'peer_response_opt_data_hex': raw[0]['peers'][0]['response_opt_data_hex'] if raw[0]['peers'] else None,
        'client_response_ecs': [ecs_text(row['reply']['ecs']) for row in raw],
        'client_response_ecs_typed': [row['reply']['ecs'] for row in raw],
        'client_response_opt_data_hex': [row['reply']['opt_data_hex'] for row in raw],
        'peer_requests': [len(row['peers']) for row in raw],
        'client_rcodes': [row['reply']['rcode'] for row in raw],
        'client_flags': [row['reply']['flags'] for row in raw],
        'answer': raw[0]['reply']['answer'],
        'answer_ttls': [row['reply']['ttl'] for row in raw],
        'late_peer_request': late,
        'cache_record_observed': False,
        'peer_observer_control': True,
    }
    require(all(row['reply']['answer'] == result['answer'] for row in raw),
            'native cold and warm A answers differed')
    return result, {'process': processes[0].pid, 'exchanges': raw,
                    'late_peer_query_hex': late_wire}


def compare_to_original(results, original):
    fields = ('client_sources', 'client_query_ecs', 'peer_query_ecs',
              'peer_response_ecs', 'client_response_ecs', 'peer_requests',
              'late_peer_request', 'answer')
    comparisons = []
    for candidate, reference in zip(results, original['results'], strict=True):
        require(candidate['scenario'] == reference['scenario'],
                'candidate and original scenario order differs')
        differences = {field: {'original': reference[field], 'rust': candidate[field]}
                       for field in fields if candidate[field] != reference[field]}
        comparisons.append({'scenario': candidate['scenario'], 'differences': differences,
                            'cache_record_ecs': 'not observed in Rust daemon'})
    return comparisons


def validate_candidate(results, spec):
    expected_client_ecs = {
        'private_socket_no_client_ecs': [None, None],
        'explicit_private_client_ecs': ['10.77.88.0/24', '10.77.88.0/24'],
        'public_socket_no_client_ecs': [None, None],
    }
    expected_client_typed = {
        'private_socket_no_client_ecs': [None, None],
        'explicit_private_client_ecs': [
            {'family': 1, 'source': 24, 'scope': 0, 'address': '10.77.88.0'},
            {'family': 1, 'source': 24, 'scope': 0, 'address': '10.77.88.0'},
        ],
        'public_socket_no_client_ecs': [None, None],
    }
    private_option = ecs_option(ipaddress.ip_address('10.77.88.0'), 24, 0).hex()
    expected_client_opt = {
        'private_socket_no_client_ecs': ['', ''],
        'explicit_private_client_ecs': [private_option, private_option],
        'public_socket_no_client_ecs': ['', ''],
    }
    require([row['scenario'] for row in results] == list(expected_client_ecs),
            'native ECS candidate scenario set differs')
    for row, scenario in zip(results, spec['scenarios'], strict=True):
        name = row['scenario']
        client_ecs = scenario['client_ecs']
        expected_query_ecs = (None if client_ecs is None else
                              f"{client_ecs['address']}/{client_ecs['source']}")
        require(row['client_sources'] == scenario['client_sources']
                and row['client_query_ecs'] == expected_query_ecs,
                f'{name}: client input observation differs')
        require(row['client_response_ecs'] == expected_client_ecs[name]
                and row['client_response_ecs_typed'] == expected_client_typed[name],
                f'{name}: client ECS policy differs')
        require(row['client_response_opt_data_hex'] == expected_client_opt[name],
                f'{name}: client OPT differs')
        require(row['peer_query_ecs'] is None and row['peer_response_ecs'] is None,
                f'{name}: private or special-use ECS disclosed upstream')
        require(row['peer_query_opt_data_hex'] == ''
                and row['peer_response_opt_data_hex'] == '',
                f'{name}: peer OPT differs')
        require(row['peer_requests'] == [1, 0] and all(type(n) is int for n in row['peer_requests'])
                and row['late_peer_request'] is False,
                f'{name}: cold/warm peer work differs')
        require(row['answer'] == spec['answer'] and row['client_rcodes'] == [0, 0]
                and row['client_flags'] == [0x8180, 0x8180]
                and len(row['answer_ttls']) == 2
                and all(type(ttl) is int for ttl in row['answer_ttls'])
                and all(0 < ttl <= spec['ttl'] for ttl in row['answer_ttls']),
                f'{name}: A reply or TTL differs')
        require(row['peer_observer_control'] is True
                and row['cache_record_observed'] is False,
                f'{name}: observer status differs')


def negative_controls(results, spec):
    bad = copy.deepcopy(results)
    bad[1]['client_response_ecs'][1] = None
    bad[1]['client_response_ecs_typed'][1] = None
    try:
        validate_candidate(bad, spec)
    except ValueError as error:
        require('client ECS policy differs' in str(error),
                f'{CONTROLS[0]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'negative control accepted: {CONTROLS[0]}')
    bad = copy.deepcopy(results)
    bad[2]['peer_query_ecs'] = '192.0.2.0/24'
    try:
        validate_candidate(bad, spec)
    except ValueError as error:
        require('disclosed upstream' in str(error),
                f'{CONTROLS[1]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'negative control accepted: {CONTROLS[1]}')
    bad = copy.deepcopy(results)
    bad[0]['peer_requests'][1] = 1
    try:
        validate_candidate(bad, spec)
    except ValueError as error:
        require('peer work differs' in str(error),
                f'{CONTROLS[2]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'negative control accepted: {CONTROLS[2]}')
    bad = copy.deepcopy(results)
    bad[0]['client_response_opt_data_hex'][1] = None
    try:
        validate_candidate(bad, spec)
    except ValueError as error:
        require('client OPT differs' in str(error),
                f'{CONTROLS[3]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'negative control accepted: {CONTROLS[3]}')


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
                    f'native ECS candidate source not committed: {path}')
    return {'source_commit': commit, 'source_committed': committed,
            'source_sha256': digests,
            'daemon_executable_sha256': sha(daemon_path),
            'rustc_version': subprocess.check_output(['rustc', '+1.99.1', '--version'],
                                                     text=True).strip(),
            'input_sha256': sha(INPUT), 'original_reference_sha256': sha(ORIGINAL)}


def validate_report(report, root=ROOT, *, require_current=True):
    spec = json.loads(INPUT.read_bytes())
    original = json.loads(ORIGINAL.read_bytes())
    validate_original(original, INPUT, root)
    build = report['provenance']
    commit = build['source_commit']
    require(report['case'] == spec['case'] == 'S05-ECS-001'
            and report['path'] == '--resolver-config/udp'
            and build['source_committed'] is True
            and build['input_sha256'] == sha(INPUT)
            and build['original_reference_sha256'] == sha(ORIGINAL)
            and build['rustc_version'].startswith('rustc 1.99.1 ')
            and len(commit) == 40 and bytes.fromhex(commit)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=root, check=False, capture_output=True).returncode == 0
            and len(build['daemon_executable_sha256']) == 64
            and bytes.fromhex(build['daemon_executable_sha256'])
            and (set(build['source_sha256']) == set(SOURCES) if require_current else
                 set(build['source_sha256']) in (set(HISTORICAL_SOURCES), set(SOURCES))),
            'native ECS candidate identity or source provenance differs')
    for path, digest in build['source_sha256'].items():
        committed_blob = subprocess.run(['git', 'show', f'{commit}:{path}'],
                                        cwd=root, check=False, capture_output=True)
        require(committed_blob.returncode == 0
                and hashlib.sha256(committed_blob.stdout).hexdigest() == digest
                and (not require_current or sha(root / path) == digest),
                f'native ECS candidate source changed: {path}')
    require(len(report['process_ids']) == 3
            and all(type(pid) is int and pid > 0 for pid in report['process_ids'])
            and len(set(report['process_ids'])) == 3
            and len(report['results']) == len(spec['scenarios']) == 3,
            'native ECS daemon process or scenario count differs')
    validate_candidate(report['results'], spec)
    negative_controls(report['results'], spec)
    require(report['reference_comparison'] == compare_to_original(report['results'], original)
            and report['controls_rejected'] == list(CONTROLS),
            'native ECS candidate comparison or controls differ')


def check_committed_sources():
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'native ECS replay sources have uncommitted changes')
    for path in SOURCES:
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'],
                              cwd=ROOT, check=False, capture_output=True)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == sha(ROOT / path),
                f'native ECS replay source not committed: {path}')
    return commit


def compare_independent(first_path, second_path, *, require_current=True):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate_report(first, require_current=require_current)
    validate_report(second, require_current=require_current)
    ids = first['process_ids'] + second['process_ids']
    require(len(ids) == len(set(ids)) == 6, 'native ECS independent process IDs reused')
    one = {key: value for key, value in first.items() if key != 'process_ids'}
    two = {key: value for key, value in second.items() if key != 'process_ids'}
    require(one == two, 'native ECS independent normalized observations differ')
    return {'case': first['case'], 'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'first_report': str(first_path), 'first_sha256': sha(first_path),
            'second_report': str(second_path), 'second_sha256': sha(second_path),
            'process_ids': ids, 'controls_rejected': first['controls_rejected']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', nargs='?', help='tdnsd executable for an isolated capture')
    parser.add_argument('--report', type=Path, help='validate a committed normalized report offline')
    parser.add_argument('--historical-report', type=Path,
                        help='validate historical source blobs without claiming current freshness')
    parser.add_argument('--compare', nargs=2, type=Path,
                        metavar=('FIRST', 'SECOND'), help='compare two committed isolated captures')
    parser.add_argument('--check-sources', action='store_true',
                        help='require all relevant replay and daemon sources to match HEAD')
    args = parser.parse_args()
    if args.check_sources:
        require(args.daemon is None and args.report is None and args.historical_report is None
                and args.compare is None,
                'source check does not start a capture')
        print(check_committed_sources())
        return
    if args.compare is not None:
        require(args.daemon is None and args.report is None and args.historical_report is None,
                'independent comparison does not start a capture')
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    if args.report is not None:
        require(args.daemon is None and args.historical_report is None,
                'offline report validation does not start tdnsd')
        validate_report(json.loads(args.report.read_bytes()))
        print('Committed native ECS private-source candidate evidence verified offline.')
        return
    if args.historical_report is not None:
        require(args.daemon is None, 'historical report validation does not start tdnsd')
        validate_report(json.loads(args.historical_report.read_bytes()), require_current=False)
        print('Historical native ECS private-source candidate source blobs verified offline.')
        return
    require(args.daemon is not None, 'tdnsd executable required for capture')
    require(Path.cwd().resolve() == ROOT, 'capture from the repository root')
    require_isolated_namespace()
    daemon_path = (ROOT / args.daemon).resolve()
    require(daemon_path.is_file(), 'tdnsd executable missing')
    spec = json.loads(INPUT.read_bytes())
    original = json.loads(ORIGINAL.read_bytes())
    validate_original(original, INPUT, ROOT)
    require(spec['case'] == 'S05-ECS-001' and len(spec['scenarios']) == 3,
            'native ECS private-source input identity differs')
    run_root = ROOT / '.reference/native-ecs-private-runs'
    run_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=run_root))
    try:
        observations = [capture_scenario(spec, scenario, folder) for scenario in spec['scenarios']]
        results, raw = zip(*observations, strict=True)
        process_ids = [entry['process'] for entry in raw]
        require(len(set(process_ids)) == 3, 'native ECS daemon processes reused')
        (folder / 'raw.json').write_text(json.dumps(raw, indent=2) + '\n')
        comparison = {'case': spec['case'], 'path': '--resolver-config/udp',
                      'provenance': provenance(daemon_path),
                      'process_ids': process_ids, 'results': results,
                      'reference_comparison': compare_to_original(results, original),
                      'controls_rejected': []}
        (folder / 'comparison.json').write_text(json.dumps(comparison, indent=2) + '\n')
        validate_candidate(results, spec)
        negative_controls(results, spec)
        comparison['controls_rejected'] = list(CONTROLS)
        (folder / 'comparison.json').write_text(json.dumps(comparison, indent=2) + '\n')
        if comparison['provenance']['source_committed']:
            validate_report(comparison)
        else:
            print('provisional native ECS report: replay source is uncommitted', file=sys.stderr)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
