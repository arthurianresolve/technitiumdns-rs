#!/usr/bin/env python3
"""Replay the frozen disjoint-ECS TTL-zero schedule through the Rust daemon.

Run captures only in fresh loopback-only namespaces. Candidate packets and
configuration remain under ignored .reference; commit typed comparisons only.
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
from compare_resolver_ecs_stale_zero_ttl import validate_reference
from compare_resolver_ecs_wire import question_wire
from policy_report_wire import record_sections
from replay_resolver_service import daemon, target


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-ecs-stale-zero-ttl-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-ecs-stale-zero-ttl-reference.json'
PEER = ('127.0.0.11', 53011)
SOURCES = (
    'tools/reference/capture_native_ecs_stale_zero_ttl.sh',
    'tools/reference/replay_native_ecs_stale_zero_ttl.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_ecs_stale_zero_ttl.py',
    'tools/reference/compare_resolver_ecs_cap_wire.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/compare_resolver_ecs.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-ecs-stale-zero-ttl-inputs.json',
    'evidence/s05/resolver-ecs-stale-zero-ttl-reference.json',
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
    'Cargo.toml',
    'crates/tdns-resolver/Cargo.toml',
    'crates/tdnsd/Cargo.toml',
    'Cargo.lock',
)
CONTROLS = (
    'zero-TTL client answer changed',
    'zero-TTL client TTL changed',
    'disjoint warm answer changed',
    'disjoint warm peer work introduced',
    'first scope refetch removed',
    'peer ECS source changed',
    'controlled peer TTL changed',
    'client ECS scope changed',
    'peer observer missing',
    'daemon source digest changed',
    'daemon executable digest changed',
    'daemon process reused',
)
NORMALIZATION = {
    'peer_udp_source_port': 'verify loopback and valid port, then replace port with *',
    'warm_disjoint_ttl': 'preserve each measured TTL; bound 58..60 and use 59 only for pair comparison',
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture():
    raw = INPUT.read_bytes()
    inputs = json.loads(raw)
    reference = json.loads(ORIGINAL.read_bytes())
    validate_reference(reference, inputs, raw)
    return inputs, reference


def require_isolated_namespace():
    parent = os.environ.get('TDNS_SCOPED_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'scoped TTL-zero capture requires a distinct network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    routes6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({row['ifname'] for row in links} == {'lo'} and not routes and not routes6,
            'scoped TTL-zero namespace has another interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


def validate_sources(commit, digests, *, require_current=True):
    require(len(commit) == 40 and bytes.fromhex(commit)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False, capture_output=True).returncode == 0
            and set(digests) == set(SOURCES),
            'scoped TTL-zero source identity differs')
    for path, digest in digests.items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'scoped TTL-zero source changed: {path}')


def source_commit():
    commit = os.environ.get('TDNS_SCOPED_SOURCE_COMMIT') or subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    digests = {name: sha(ROOT / name) for name in SOURCES}
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    committed = not dirty
    if committed:
        validate_sources(commit, digests)
    return commit, committed, digests


def ecs(wire, inputs, label, *, dnssec_ok=False):
    _answers, _authorities, additionals = record_sections(wire)
    require(len(additionals) == 1, f'{label} OPT count differs')
    opt, = additionals
    require(opt.owner == '' and opt.kind == 41
            and opt.dns_class == inputs['udp_limit']
            and opt.ttl == (0x8000 if dnssec_ok else 0),
            f'{label} OPT header differs')
    data = opt.data
    require(len(data) >= 8, f'{label} ECS missing or truncated')
    code, length, family, source, scope = struct.unpack_from('!HHHBB', data)
    address_bytes = data[8:]
    require(code == 8 and length == 4 + len(address_bytes)
            and family == 1 and source <= 32 and scope <= 32
            and len(address_bytes) == (source + 7) // 8,
            f'{label} ECS option shape differs')
    address = ipaddress.IPv4Address(address_bytes + bytes(4 - len(address_bytes)))
    require(address == ipaddress.ip_network((address, source), strict=False).network_address,
            f'{label} ECS host bits differ')
    return {'family': family, 'source': source, 'scope': scope, 'address': str(address)}


def inspect_peer_query(wire, inputs):
    require(len(wire) >= 12, 'scoped TTL-zero peer query truncated')
    ident, flags, questions, answers, authorities, additionals = struct.unpack_from('!6H', wire)
    question = question_wire(inputs['name'])
    require((flags, questions, answers, authorities, additionals) == (0x0100, 1, 0, 0, 1)
            and wire[12:12 + len(question)] == question,
            'scoped TTL-zero peer query header or question differs')
    return ident, ecs(wire, inputs, 'peer query', dnssec_ok=True)


def inspect_client_reply(wire, inputs, ident):
    require(len(wire) >= 12, 'scoped TTL-zero client reply truncated')
    actual, flags, questions, answers, authorities, additionals = struct.unpack_from('!6H', wire)
    question = question_wire(inputs['name'])
    require(actual == ident
            and (flags, questions, answers, authorities, additionals) == (0x8180, 1, 1, 0, 1)
            and wire[12:12 + len(question)] == question,
            'scoped TTL-zero client reply header or question differs')
    records, negative, _opt = record_sections(wire)
    require(len(records) == 1 and not negative
            and records[0].owner == inputs['name']
            and records[0].kind == 1 and records[0].dns_class == 1
            and len(records[0].data) == 4,
            'scoped TTL-zero client A answer shape differs')
    return {'id': ident, 'answer': str(ipaddress.IPv4Address(records[0].data)),
            'ttl': records[0].ttl, 'ecs': ecs(wire, inputs, 'client reply')}


def inspect_peer_reply(wire, inputs, ident):
    actual, flags, questions, answers, authorities, additionals = struct.unpack_from('!6H', wire)
    question = question_wire(inputs['name'])
    require(actual == ident
            and (flags, questions, answers, authorities, additionals) == (0x8180, 1, 1, 0, 1)
            and wire[12:12 + len(question)] == question,
            'scoped TTL-zero controlled peer reply header or question differs')
    records, negative, _opt = record_sections(wire)
    require(len(records) == 1 and not negative
            and records[0].owner == inputs['name']
            and records[0].kind == 1 and records[0].dns_class == 1
            and len(records[0].data) == 4,
            'scoped TTL-zero controlled peer A answer shape differs')
    return {'answer': str(ipaddress.IPv4Address(records[0].data)),
            'ttl': records[0].ttl, 'ecs': ecs(wire, inputs, 'peer response')}


def trace(folder, kind, wire):
    with (folder / 'wire.jsonl').open('a') as output:
        output.write(json.dumps({'event': kind, 'wire_hex': wire.hex()}) + '\n')


def exchange(client, peer, query, peer_response, inputs, folder):
    ident = struct.unpack_from('!H', query)[0]
    trace(folder, 'client_query', query)
    client.send(query)
    peer_rows = []
    deadline = time.monotonic() + inputs['client_timeout_ms'] / 1000
    while True:
        remaining = deadline - time.monotonic()
        require(remaining > 0, 'scoped TTL-zero client timed out')
        ready, _, _ = select.select([peer, client], [], [], remaining)
        require(ready, 'scoped TTL-zero peer or client timed out')
        if peer in ready:
            wire, remote = peer.recvfrom(4096)
            trace(folder, 'peer_query', wire)
            require(len(peer_rows) < 8 and remote[0] == '127.0.0.1'
                    and 0 < remote[1] <= 65535,
                    'scoped TTL-zero peer work unbounded or non-loopback')
            peer_id, outbound_ecs = inspect_peer_query(wire, inputs)
            response = struct.pack('!H', peer_id) + peer_response[2:]
            controlled = inspect_peer_reply(response, inputs, peer_id)
            trace(folder, 'peer_response', response)
            peer.sendto(response, remote)
            peer_rows.append({'query_ecs': outbound_ecs,
                              'response': controlled,
                              'query_hex': wire.hex(), 'response_hex': response.hex(),
                              'requester': f'{remote[0]}:{remote[1]}'})
        if client in ready:
            reply = client.recv(4096)
            trace(folder, 'client_reply', reply)
            parsed = inspect_client_reply(reply, inputs, ident)
            return parsed, peer_rows, reply.hex()


def capture(folder, inputs, reference):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(PEER)
        peer.settimeout(4)
        route = target(peer, '127.0.0.1')
        route['ecs'] = True
        processes = []
        with daemon(peer, views=[{'clients': '0.0.0.0/0', 'default': route}],
                    processes=processes, max_ecs_v4=inputs['max_source'],
                    client_ms=inputs['client_timeout_ms'],
                    worker_ms=inputs['forwarder_timeout_ms'],
                    stale_secs=inputs['stale_window'],
                    stale_wait_ms=inputs['refresh_wait_ms'],
                    stale_retry_secs=inputs['expiry_reset_ttl']) as (client, _):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as observer:
                observer.bind(('127.0.0.1', 0))
                marker = b's05-ecs-stale-zero-ttl'
                observer.sendto(marker, PEER)
                observed, source = peer.recvfrom(64)
                require(observed == marker and source == observer.getsockname(),
                        'scoped TTL-zero peer observer control failed')
            rows = []
            for index, step in enumerate(inputs['steps']):
                if index == 2:
                    time.sleep(inputs['wait_before_lookup_ms'] / 1000)
                frozen = reference['trial']['rows'][index]
                query = bytes.fromhex(frozen['query_hex'])
                response = (bytes.fromhex(frozen['peer']['response_hex'])
                            if frozen['peer'] is not None else b'')
                reply, peers, reply_hex = exchange(client, peer, query, response,
                                                  inputs, folder)
                rows.append({'id': step['id'], 'reply': reply,
                             'peer_requests': len(peers), 'peer': peers,
                             'query_hex': query.hex(), 'reply_hex': reply_hex})
                late, _, _ = select.select([peer], [], [], inputs['observation_ms'] / 1000)
                if late:
                    wire, _remote = peer.recvfrom(4096)
                    trace(folder, 'late_peer_query', wire)
                    rows[-1]['late_peer_request'] = True
                else:
                    rows[-1]['late_peer_request'] = False
        require(len(processes) == 1, 'scoped TTL-zero daemon process observer missing')
    (folder / 'raw.json').write_text(json.dumps({'process_id': processes[0].pid,
                                                  'rows': rows}, indent=2) + '\n')
    typed = [{key: value for key, value in row.items() if key not in ('query_hex', 'reply_hex')}
             for row in rows]
    for row in typed:
        for item in row['peer']:
            item.pop('query_hex')
            item.pop('response_hex')
            item['requester'] = '127.0.0.1:*'
    return {'rows': typed, 'peer_observer_control': True,
            'direct_cache_state_observed': False}, processes[0].pid


def expected_reply(inputs, index):
    step = inputs['steps'][index]
    return {'id': inputs['first_id'] + index,
            'answer': ('192.0.2.2' if index == 3 else step['peer_answer']),
            'ttl': (None if index == 3 else step['peer_ttl']),
            'ecs': {'family': 1, 'source': step['source'],
                    'scope': step['peer_scope'], 'address': step['address']}}


def validate_candidate(result, inputs):
    require(result['peer_observer_control'] is True
            and result['direct_cache_state_observed'] is False
            and len(result['rows']) == len(inputs['steps']) == 5,
            'scoped TTL-zero observer or row count differs')
    for index, (step, row) in enumerate(zip(inputs['steps'], result['rows'], strict=True)):
        expected = expected_reply(inputs, index)
        require(row['id'] == step['id'] and row['reply']['id'] == expected['id'],
                f'scoped TTL-zero step {index} identity differs')
        require(row['reply']['answer'] == expected['answer'],
                f'scoped TTL-zero step {index} client answer differs')
        if index == 3:
            require(type(row['reply']['ttl']) is int and 58 <= row['reply']['ttl'] <= 60,
                    'scoped TTL-zero disjoint warm TTL differs')
        else:
            require(row['reply']['ttl'] == expected['ttl'],
                    f'scoped TTL-zero step {index} client TTL differs')
        require(row['reply']['ecs'] == expected['ecs'],
                f'scoped TTL-zero step {index} client ECS differs')
        expected_count = [1, 1, 1, 0, 1][index]
        require(row['peer_requests'] == expected_count
                and len(row['peer']) == expected_count
                and row['late_peer_request'] is False,
                f'scoped TTL-zero step {index} peer work differs')
        if expected_count:
            peer_row, = row['peer']
            peer_ecs = {'family': 1, 'source': inputs['max_source'], 'scope': 0,
                        'address': str(ipaddress.ip_network(
                            (step['address'], inputs['max_source']), strict=False).network_address)}
            require(peer_row['query_ecs'] == peer_ecs,
                    f'scoped TTL-zero step {index} peer ECS query differs')
            require(peer_row['response'] == {'answer': step['peer_answer'],
                                            'ttl': step['peer_ttl'],
                                            'ecs': dict(peer_ecs, scope=step['peer_scope'])},
                    f'scoped TTL-zero step {index} peer response differs')
            require(peer_row['requester'] == '127.0.0.1:*',
                    f'scoped TTL-zero step {index} peer requester differs')


def negative_controls(result, inputs):
    changes = (
        (lambda row: row['rows'][2]['reply'].__setitem__('answer', '192.0.2.9'),
         'step 2 client answer differs'),
        (lambda row: row['rows'][2]['reply'].__setitem__('ttl', 30),
         'step 2 client TTL differs'),
        (lambda row: row['rows'][3]['reply'].__setitem__('answer', '192.0.2.9'),
         'step 3 client answer differs'),
        (lambda row: row['rows'][3].__setitem__('peer_requests', 1),
         'step 3 peer work differs'),
        (lambda row: row['rows'][4].__setitem__('peer_requests', 0),
         'step 4 peer work differs'),
        (lambda row: row['rows'][2]['peer'][0]['query_ecs'].__setitem__('source', 25),
         'step 2 peer ECS query differs'),
        (lambda row: row['rows'][2]['peer'][0]['response'].__setitem__('ttl', 30),
         'step 2 peer response differs'),
        (lambda row: row['rows'][3]['reply']['ecs'].__setitem__('scope', 0),
         'step 3 client ECS differs'),
        (lambda row: row.__setitem__('peer_observer_control', False),
         'observer or row count differs'),
    )
    for label, (change, reason) in zip(CONTROLS[:9], changes, strict=True):
        bad = copy.deepcopy(result)
        change(bad)
        try:
            validate_candidate(bad, inputs)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'negative control accepted: {label}')


def comparison(result, reference):
    original = reference['comparison']
    return {'responses': [{'original': expected, 'rust': row['reply']}
                          for expected, row in zip(original['responses'], result['rows'], strict=True)],
            'peer_requests': {'original': original['peer_requests'],
                              'rust': [row['peer_requests'] for row in result['rows']]},
            'original_retained_after': original['retained_after'],
            'rust_direct_cache_state': 'not observed by daemon probe'}


def validate_report(report, *, require_current=True):
    inputs, reference = fixture()
    build = report['provenance']
    require(report['case'] == inputs['case'] and report['path'] == '--resolver-config/udp'
            and build['source_committed'] is True
            and build['input_sha256'] == sha(INPUT)
            and build['original_reference_sha256'] == sha(ORIGINAL)
            and build['rustc_version'].startswith('rustc 1.99.1 ')
            and len(build['daemon_executable_sha256']) == 64
            and bytes.fromhex(build['daemon_executable_sha256'])
            and report['normalization'] == NORMALIZATION,
            'scoped TTL-zero report provenance differs')
    validate_sources(build['source_commit'], build['source_sha256'],
                     require_current=require_current)
    require(type(report['process_id']) is int and report['process_id'] > 0,
            'scoped TTL-zero process observer missing')
    validate_candidate(report['result'], inputs)
    negative_controls(report['result'], inputs)
    changed = copy.deepcopy(build['source_sha256'])
    changed[SOURCES[0]] = '0' * 64
    try:
        validate_sources(build['source_commit'], changed,
                         require_current=require_current)
    except ValueError as error:
        require('source changed' in str(error),
                f'{CONTROLS[9]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'negative control accepted: {CONTROLS[9]}')
    require(report['reference_comparison'] == comparison(report['result'], reference)
            and report['controls_rejected'] == list(CONTROLS),
            'scoped TTL-zero original comparison or controls differ')


def normalized(report):
    result = copy.deepcopy(report)
    result['result']['rows'][3]['reply']['ttl'] = 59
    result['reference_comparison']['responses'][3]['rust']['ttl'] = 59
    return result


def compare_pair(first, second):
    require(first['process_id'] != second['process_id'],
            'scoped TTL-zero daemon process reused')
    require(first['provenance']['daemon_executable_sha256']
            == second['provenance']['daemon_executable_sha256'],
            'scoped TTL-zero daemon executable digest differs')
    left, right = normalized(first), normalized(second)
    left.pop('process_id')
    right.pop('process_id')
    require(left == right, 'scoped TTL-zero independent normalized observations differ')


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
                f'{CONTROLS[10]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'negative control accepted: {CONTROLS[10]}')
    bad = copy.deepcopy(second)
    bad['process_id'] = first['process_id']
    try:
        compare_pair(first, bad)
    except ValueError as error:
        require('daemon process reused' in str(error),
                f'{CONTROLS[11]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'negative control accepted: {CONTROLS[11]}')
    return {'case': first['case'], 'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'first_report': str(first_path), 'first_sha256': sha(first_path),
            'second_report': str(second_path), 'second_sha256': sha(second_path),
            'process_ids': [first['process_id'], second['process_id']],
            'controls_rejected': list(CONTROLS)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', nargs='?', help='tdnsd executable for an isolated capture')
    parser.add_argument('--check-sources', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--compare', nargs=2, type=Path)
    args = parser.parse_args()
    if args.check_sources:
        require(not args.daemon and not args.report and not args.compare,
                'source check does not start a capture')
        commit, committed, _ = source_commit()
        require(committed, 'scoped TTL-zero replay source is uncommitted')
        print(commit)
        return
    if args.report:
        require(not args.daemon and not args.compare,
                'offline validation does not start a daemon')
        validate_report(json.loads(args.report.read_bytes()))
        print('Committed scoped TTL-zero candidate evidence verified offline.')
        return
    if args.compare:
        require(not args.daemon, 'independent comparison does not start a daemon')
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    require(args.daemon is not None and Path.cwd().resolve() == ROOT,
            'capture requires tdnsd and the repository root')
    require_isolated_namespace()
    inputs, reference = fixture()
    daemon_path = (ROOT / args.daemon).resolve()
    require(daemon_path.is_file(), 'tdnsd executable missing')
    run_root = ROOT / '.reference/native-ecs-stale-zero-ttl-runs'
    run_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=run_root))
    try:
        result, process_id = capture(folder, inputs, reference)
        commit, committed, digests = source_commit()
        report = {'case': inputs['case'], 'path': '--resolver-config/udp',
                  'provenance': {'source_commit': commit, 'source_committed': committed,
                                 'source_sha256': digests,
                                 'daemon_executable_sha256': sha(daemon_path),
                                 'rustc_version': subprocess.check_output(
                                     ['rustc', '+1.99.1', '--version'], text=True).strip(),
                                 'input_sha256': sha(INPUT),
                                 'original_reference_sha256': sha(ORIGINAL)},
                  'process_id': process_id, 'result': result,
                  'reference_comparison': comparison(result, reference),
                  'controls_rejected': list(CONTROLS),
                  'normalization': NORMALIZATION}
        (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
        validate_candidate(result, inputs)
        negative_controls(result, inputs)
        if committed:
            validate_report(report)
        else:
            print('provisional scoped TTL-zero report: source is uncommitted',
                  file=sys.stderr)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
