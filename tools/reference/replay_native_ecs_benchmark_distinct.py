#!/usr/bin/env python3
"""Replay source-dependent peer answers for benchmarking-range ECS sockets."""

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
from compare_resolver_ecs_benchmark_distinct import validate_reference as validate_original
from compare_resolver_ecs_private import check_packet
from policy_report_wire import record_sections
from replay_native_ecs_private import (
    PEER, ecs_text, inspect_client_reply, native_peer_query_without_do,
    packet_ecs, peer_reply, query,
)
from replay_resolver_service import daemon, target


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-ecs-benchmark-distinct-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-ecs-benchmark-distinct-reference.json'
SOURCES = (
    'tools/reference/capture_native_ecs_benchmark_distinct.sh',
    'tools/reference/replay_native_ecs_benchmark_distinct.py',
    'tools/reference/replay_native_ecs_private.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_ecs_benchmark_distinct.py',
    'tools/reference/compare_resolver_ecs_private.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-ecs-benchmark-distinct-inputs.json',
    'evidence/s05/resolver-ecs-benchmark-distinct-reference.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/child.rs',
    'crates/tdns-resolver/src/backend/diagnostics.rs',
    'crates/tdns-resolver/src/backend/udp.rs',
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
    'Cargo.lock',
    'crates/tdns-cache/Cargo.toml',
    'crates/tdns-resolver/Cargo.toml',
    'crates/tdns-wire/Cargo.toml',
    'crates/tdnsd/Cargo.toml',
)
CONTROLS = (
    'changed client A answer',
    'added peer query ECS',
    'added disjoint peer work',
    'added client response ECS',
    'changed committed source digest',
)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def wire_record(raw):
    exchanges = raw['exchanges']
    require(len(exchanges) == 3
            and [len(exchange['peers']) for exchange in exchanges] == [1, 0, 0],
            'native benchmark-distinct peer trace shape changed')
    peer = exchanges[0]['peers'][0]
    query = bytes.fromhex(peer['query_hex'])
    response = bytes.fromhex(peer['response_hex'])
    require(len(query) >= 12 and len(response) >= 12
            and query[:2] == response[:2],
            'native benchmark-distinct peer DNS ID correlation changed')
    return {'client_queries': [exchange['query_hex'] for exchange in exchanges],
            'client_replies': [exchange['reply_hex'] for exchange in exchanges],
            'peer': {'query_hex': (b'\0\0' + query[2:]).hex(),
                     'response_hex': (b'\0\0' + response[2:]).hex(),
                     'source_ip': peer['source_ip']}}


def load_inputs():
    inputs = json.loads(INPUT.read_bytes())
    require(inputs['case'] == 'S05-ECS-001'
            and inputs['name'] == 'ecs-benchmark-distinct.lab.example.com'
            and inputs['scenario'] == 'benchmark_socket_distinct_peer_answers'
            and inputs['answers_by_peer_ecs'] == {
                '198.18.0.0/24': '192.0.2.84',
                '198.19.0.0/24': '192.0.2.85',
                'none': '192.0.2.84',
            }
            and inputs['ttl'] == 60 and inputs['max_source'] == 24
            and inputs['first_id'] == 32450
            and inputs['client_sources'] == ['198.18.0.31', '198.18.0.32', '198.19.0.33']
            and inputs['client_ecs'] is None, 'benchmark-distinct frozen input profile changed')
    original = json.loads(ORIGINAL.read_bytes())
    validate_original(original)
    require(original['case'] == inputs['case']
            and original['input_sha256'] == sha(INPUT),
            'benchmark-distinct original report or input identity changed')
    return inputs, original


def require_isolated_namespace():
    parent = os.environ.get('TDNS_ECS_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'run only in a distinct network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    v6_routes = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({link['ifname'] for link in links} == {'lo'} and not routes and not v6_routes,
            'isolated network namespace has another interface or route')
    addresses = json.loads(subprocess.check_output(['ip', '-j', '-4', 'address', 'show', 'dev', 'lo'],
                                                   text=True))
    configured = {item['local'] for link in addresses for item in link.get('addr_info', [])}
    require(set(['127.0.0.1', '198.18.0.31', '198.18.0.32', '198.19.0.33']) <= configured,
            'distinct-answer client source addresses missing')


def capture_scenario(spec, folder):
    scenario = {'name': spec['scenario'], 'client_sources': spec['client_sources'],
                'client_ecs': spec['client_ecs']}
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.bind(PEER)
    peer.settimeout(4)
    trace_path = folder / 'wire.jsonl'

    def trace(kind, wire):
        with trace_path.open('a') as output:
            output.write(json.dumps({'event': kind, 'wire_hex': wire.hex()}) + '\n')

    processes = []
    route = target(peer, '127.0.0.1')
    route['ecs'] = True
    raw = []
    try:
        with daemon(peer, views=[{'clients': '0.0.0.0/0', 'default': route}],
                    processes=processes, max_ecs_v4=spec['max_source'],
                    max_ecs_v6=56) as (_unused, listener):
            marker = b's5d'
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
                control.bind(('127.0.0.1', 0))
                control.sendto(marker, PEER)
                observed, source = peer.recvfrom(32)
                require(observed == marker and source == control.getsockname(),
                        'native distinct-answer peer observer failed')
            clients = []
            try:
                for index, source in enumerate(spec['client_sources']):
                    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    client.bind((source, 0))
                    client.connect(listener)
                    clients.append(client)
                    ident = spec['first_id'] + index
                    request = query(spec, scenario, ident)
                    trace('client_query', request)
                    client.send(request)
                    peers = []
                    deadline = time.monotonic() + 5
                    while True:
                        remaining = deadline - time.monotonic()
                        require(remaining > 0, 'native distinct-answer client timed out')
                        ready, _, _ = select.select([peer, client], [], [], remaining)
                        require(ready, 'native distinct-answer client or peer timed out')
                        if peer in ready:
                            wire, remote = peer.recvfrom(4096)
                            trace('peer_query', wire)
                            require(len(peers) < 8 and remote[0] == '127.0.0.1',
                                    'native distinct-answer peer unbounded or non-loopback')
                            outbound = packet_ecs(wire, spec, 'peer query',
                                                  dnssec_ok=True)
                            peer_key = ecs_text(outbound) if outbound is not None else 'none'
                            require(peer_key in spec['answers_by_peer_ecs'],
                                    f'unexpected distinct-answer peer ECS: {peer_key}')
                            answer_spec = dict(spec, answer=spec['answers_by_peer_ecs'][peer_key])
                            response, sent, query_opt, response_opt = peer_reply(wire, answer_spec)
                            trace('peer_response', response)
                            peer.sendto(response, remote)
                            peers.append({'query_hex': wire.hex(), 'response_hex': response.hex(),
                                          'query_ecs': sent,
                                          'response_ecs': packet_ecs(response, spec, 'peer response'),
                                          'query_opt_data_hex': query_opt,
                                          'response_opt_data_hex': response_opt,
                                          'answer': answer_spec['answer'],
                                          'source_ip': remote[0]})
                        if client in ready:
                            reply = client.recv(4096)
                            trace('client_reply', reply)
                            parsed = inspect_client_reply(reply, spec, ident)
                            raw.append({'source': client.getsockname()[0],
                                        'query_hex': request.hex(), 'reply_hex': reply.hex(),
                                        'reply': parsed, 'peers': peers})
                            break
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
    require(len(processes) == 1, 'native distinct-answer daemon process missing')
    result = {
        'scenario': spec['scenario'], 'client_sources': [row['source'] for row in raw],
        'client_query_ecs': None,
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
        'client_answers': [row['reply']['answer'] for row in raw],
        'peer_answers': [peer_row['answer'] for row in raw
                         for peer_row in row['peers']],
        'answer_ttls': [row['reply']['ttl'] for row in raw],
        'late_peer_request': late, 'cache_record_observed': False,
        'peer_observer_control': True,
    }
    return result, {'process': processes[0].pid, 'exchanges': raw,
                    'late_peer_query_hex': late_wire}


def check_committed_sources():
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'native benchmark-distinct replay has uncommitted sources')
    digests = {name: sha(ROOT / name) for name in SOURCES}
    for name, digest in digests.items():
        blob = subprocess.run(['git', 'show', f'{commit}:{name}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest,
                f'native benchmark-distinct replay source not committed: {name}')
    return commit, digests


def provenance(binary):
    commit, digests = check_committed_sources()
    return {'source_commit': commit, 'source_sha256': digests,
            'daemon_executable_sha256': sha(binary),
            'rustc_version': subprocess.check_output(
                ['rustc', '+1.99.1', '--version'], text=True).strip(),
            'input_sha256': sha(INPUT), 'original_sha256': sha(ORIGINAL)}


def validate_provenance(build, *, require_current=True):
    commit = build['source_commit']
    require(len(commit) == 40 and bytes.fromhex(commit)
            and set(build['source_sha256']) == set(SOURCES)
            and build['rustc_version'].startswith('rustc 1.99.1 ')
            and len(build['daemon_executable_sha256']) == 64
            and bytes.fromhex(build['daemon_executable_sha256'])
            and build['input_sha256'] == sha(INPUT)
            and build['original_sha256'] == sha(ORIGINAL)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False, capture_output=True).returncode == 0,
            'native benchmark-distinct source or binary identity changed')
    for name, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{name}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / name) == digest),
                f'native benchmark-distinct committed source changed: {name}')


def client_ttl(raw):
    answers, _, _ = record_sections(bytes.fromhex(raw))
    require(len(answers) == 1, 'native benchmark-distinct client answer count changed')
    return answers[0].ttl


def validate_wire(wire, inputs, typed_ttls, *, expected_do=True):
    require(len(wire['client_queries']) == len(wire['client_replies']) == 3,
            'native benchmark-distinct client packet count changed')
    for offset, (request, response) in enumerate(zip(
            wire['client_queries'], wire['client_replies'], strict=True)):
        ident = inputs['first_id'] + offset
        check_packet(request, inputs, ident=ident, response=False, option=b'',
                     label='native benchmark-distinct client query')
        ttl = client_ttl(response)
        require(ttl == typed_ttls[offset],
                'native benchmark-distinct typed and wire TTL differ')
        check_packet(response, dict(inputs, answer='192.0.2.84', ttl=ttl), ident=ident,
                     response=True, option=b'',
                     label='native benchmark-distinct client reply')
    peer = wire['peer']
    require(peer['source_ip'] == '127.0.0.1',
            'native benchmark-distinct peer socket source changed')
    check_packet(native_peer_query_without_do(peer['query_hex'], inputs,
                                              expected_do=expected_do),
                 inputs, ident=0, response=False, option=b'',
                 label='native benchmark-distinct peer query')
    check_packet(peer['response_hex'], dict(inputs, answer='192.0.2.84'),
                 ident=0, response=True, option=b'',
                 label='native benchmark-distinct peer reply')


def validate_candidate(result, inputs, *, expected_do=True):
    row, wire = result['scenario'], result['wire']
    require(row['scenario'] == inputs['scenario']
            and row['client_sources'] == inputs['client_sources']
            and row['client_query_ecs'] is None
            and row['peer_query_ecs'] is None
            and row['peer_response_ecs'] is None
            and row['peer_query_opt_data_hex'] == ''
            and row['peer_response_opt_data_hex'] == ''
            and row['client_response_ecs'] == [None, None, None]
            and row['client_response_ecs_typed'] == [None, None, None]
            and row['client_response_opt_data_hex'] == ['', '', ''],
            'native benchmark-distinct ECS option changed')
    require(row['peer_requests'] == [1, 0, 0]
            and row['late_peer_request'] is False
            and row['peer_observer_control'] is True,
            'native benchmark-distinct peer work changed')
    require(row['client_answers'] == ['192.0.2.84'] * 3
            and row['peer_answers'] == ['192.0.2.84']
            and row['client_rcodes'] == [0, 0, 0]
            and row['client_flags'] == [0x8180, 0x8180, 0x8180]
            and len(row['answer_ttls']) == 3
            and row['answer_ttls'][0] == inputs['ttl']
            and all(type(ttl) is int and inputs['ttl'] - 2 <= ttl <= inputs['ttl']
                    for ttl in row['answer_ttls'][1:])
            and row['cache_record_observed'] is False,
            'native benchmark-distinct answer, TTL or cache observation changed')
    validate_wire(wire, inputs, row['answer_ttls'], expected_do=expected_do)


def reference_comparison(result, original):
    row = result['scenario']
    observed = original['comparison']
    return {'peer_query_ecs': {'original': observed['peer_query_ecs'],
                               'rust': [row['peer_query_ecs']]},
            'peer_response_ecs': {'original': observed['peer_response_ecs'],
                                  'rust': [row['peer_response_ecs']]},
            'client_response_ecs': {'original': observed['client_response_ecs'],
                                    'rust': row['client_response_ecs']},
            'peer_requests': {'original': observed['peer_requests'],
                              'rust': row['peer_requests']},
            'client_answers': {'original': observed['client_answers'],
                               'rust': row['client_answers']},
            'peer_answers': {'original': observed['peer_answers'],
                             'rust': row['peer_answers']},
            'direct_cache_metadata': {'original': observed['cache_records'],
                                      'rust': 'unobserved in daemon replay'}}


def negative_controls(report, inputs, *, expected_do=True):
    def reject(label, reason, change):
        bad = copy.deepcopy(report)
        change(bad)
        try:
            validate_candidate(bad['result'], inputs, expected_do=expected_do)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'native benchmark-distinct control accepted: {label}')

    answer = ipaddress.ip_address(inputs['answers_by_peer_ecs']['none']).packed.hex()
    def change_answer(bad):
        wire = bad['result']['wire']['client_replies'][1]
        require(wire.count(answer) == 1, 'native benchmark-distinct A control missing answer')
        bad['result']['wire']['client_replies'][1] = wire.replace(answer, 'c0000263')
    reject(CONTROLS[0], 'client reply A answer changed', change_answer)

    def add_peer_ecs(bad):
        wire = bytes.fromhex(bad['result']['wire']['peer']['query_hex'])
        require(wire[-2:] == b'\0\0', 'native benchmark-distinct peer control missing empty OPT')
        bad['result']['wire']['peer']['query_hex'] = (
            wire[:-2] + b'\0\x08' + b'\0\x08\0\x04\0\x01\0\0').hex()
    reject(CONTROLS[1], 'peer query ECS option changed', add_peer_ecs)

    reject(CONTROLS[2], 'peer work changed',
           lambda bad: bad['result']['scenario']['peer_requests'].__setitem__(2, 1))

    def add_client_ecs(bad):
        wire = bytes.fromhex(bad['result']['wire']['client_replies'][1])
        require(wire[-2:] == b'\0\0', 'native benchmark-distinct client control missing empty OPT')
        bad['result']['wire']['client_replies'][1] = (
            wire[:-2] + b'\0\x08' + b'\0\x08\0\x04\0\x01\0\0').hex()
    reject(CONTROLS[3], 'client reply ECS option changed', add_client_ecs)

    bad = copy.deepcopy(report['provenance'])
    bad['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        validate_provenance(bad)
    except ValueError as error:
        require('committed source changed' in str(error),
                f'{CONTROLS[4]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'native benchmark-distinct control accepted: {CONTROLS[4]}')


def validate_report(report, *, require_current=True, expected_do=None):
    if expected_do is None:
        expected_do = require_current
    inputs, original = load_inputs()
    require(report['case'] == inputs['case']
            and report['path'] == '--resolver-config/udp'
            and len(report['process_ids']) == 1
            and type(report['process_ids'][0]) is int
            and report['process_ids'][0] > 0
            and report['controls_rejected'] == list(CONTROLS),
            'native benchmark-distinct report process or control identity changed')
    validate_provenance(report['provenance'], require_current=require_current)
    validate_candidate(report['result'], inputs, expected_do=expected_do)
    require(report['reference_comparison'] == reference_comparison(report['result'], original),
            'native benchmark-distinct original comparison changed')
    negative_controls(report, inputs, expected_do=expected_do)


def compare_independent(first_path, second_path, *, require_current=True, expected_do=None):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate_report(first, require_current=require_current, expected_do=expected_do)
    validate_report(second, require_current=require_current, expected_do=expected_do)
    compare_pair(first, second)

    pair_controls = []
    for label, reason, change in (
            ('reused process across captures', 'process reused across captures',
             lambda report: report['process_ids'].__setitem__(0, first['process_ids'][0])),
            ('changed daemon digest across captures', 'daemon digest differs',
             lambda report: report['provenance'].__setitem__(
                 'daemon_executable_sha256', '0' * 64))):
        bad = copy.deepcopy(second)
        change(bad)
        try:
            compare_pair(first, bad)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
            pair_controls.append(label)
        else:
            raise ValueError(f'native benchmark-distinct pair control accepted: {label}')
    return {'case': first['case'],
            'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'first_sha256': sha(first_path), 'second_sha256': sha(second_path),
            'process_ids': first['process_ids'] + second['process_ids'],
            'controls_rejected': first['controls_rejected'],
            'pair_controls_rejected': pair_controls}


def compare_pair(first, second):
    require(first['process_ids'][0] != second['process_ids'][0],
            'native benchmark-distinct process reused across captures')
    require(first['provenance']['daemon_executable_sha256']
            == second['provenance']['daemon_executable_sha256'],
            'native benchmark-distinct daemon digest differs across captures')
    one = comparable_outcome(first)
    two = comparable_outcome(second)
    require(one == two, 'native benchmark-distinct normalized outcomes differ')


def comparable_outcome(report):
    """Normalize verified TTL variation while retaining exact bytes in each report."""
    result = copy.deepcopy({key: value for key, value in report.items()
                            if key != 'process_ids'})
    row = result['result']['scenario']
    row['answer_ttls'] = ['verified-cold', 'verified-warm', 'verified-warm']
    for index, raw in enumerate(result['result']['wire']['client_replies']):
        packet = bytearray.fromhex(raw)
        answers, _, _ = record_sections(packet)
        require(len(answers) == 1, 'native benchmark-distinct TTL normalization shape changed')
        # Record.offset points to RDATA; TTL occupies the four bytes preceding RDLENGTH.
        ttl_offset = answers[0].offset - 6
        require(struct.unpack_from('!I', packet, ttl_offset)[0]
                == report['result']['scenario']['answer_ttls'][index],
                'native benchmark-distinct TTL normalization differs from typed value')
        struct.pack_into('!I', packet, ttl_offset, 0)
        result['result']['wire']['client_replies'][index] = packet.hex()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', nargs='?', type=Path)
    parser.add_argument('--check-sources', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--compare', nargs=2, type=Path, metavar=('FIRST', 'SECOND'))
    args = parser.parse_args()
    if args.check_sources:
        require(args.daemon is None and args.report is None and args.compare is None,
                'source check does not start a daemon')
        print(check_committed_sources()[0])
        return
    if args.report:
        require(args.daemon is None and args.compare is None,
                'offline validation does not start a daemon')
        validate_report(json.loads(args.report.read_bytes()))
        print('Native benchmark-distinct daemon report verified offline.')
        return
    if args.compare:
        require(args.daemon is None, 'offline comparison does not start a daemon')
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    require(args.daemon is not None, 'supply a daemon executable')
    require(Path.cwd().resolve() == ROOT, 'capture from repository root')
    require_isolated_namespace()
    binary = (ROOT / args.daemon).resolve()
    require(binary.is_file(), 'native benchmark-distinct daemon executable missing')
    inputs, original = load_inputs()
    run_root = ROOT / '.reference/native-ecs-benchmark-distinct-runs'
    run_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=run_root))
    try:
        result, raw = capture_scenario(inputs, folder)
        wire = wire_record(raw)
        (folder / 'raw.json').write_text(json.dumps(raw, indent=2) + '\n')
        report = {'case': inputs['case'], 'path': '--resolver-config/udp',
                  'provenance': provenance(binary),
                  'process_ids': [raw['process']],
                  'result': {'scenario': result, 'wire': wire},
                  'reference_comparison': None,
                  'controls_rejected': list(CONTROLS)}
        report['reference_comparison'] = reference_comparison(report['result'], original)
        (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
        validate_report(report)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
