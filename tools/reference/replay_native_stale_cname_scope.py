#!/usr/bin/env python3
"""Replay the original changed-CNAME stale-scope input through the Rust daemon."""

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
from compare_resolver_ecs_wire import ecs_option, question_wire
from compare_resolver_stale_cname_scope import (
    inputs as original_inputs, packet_fields, validate_report as validate_original,
)
from policy_report_wire import read_name
from replay_resolver_service import channel, daemon, target


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-stale-cname-scope-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-stale-cname-scope-reference.json'
PEER = ('127.0.0.11', 53011)
CONTROLS = (
    'old broad fallback answer changed', 'changed CNAME peer work removed',
    'held early reply ordering removed', 'peer observer missing',
    'committed source digest changed', 'daemon binary digest changed',
    'daemon process reused',
)
POST_FIX_CONTROLS = (
    'recovery scoped answer changed', 'changed CNAME peer work removed',
    'held reply ordering reversed', 'peer observer missing',
    'committed source digest changed', 'daemon binary digest changed',
    'daemon process reused',
)


def controls_for(phase):
    return CONTROLS if phase == 'pre_fix' else POST_FIX_CONTROLS
SOURCES = (
    'tools/reference/capture_native_stale_cname_scope.sh',
    'tools/reference/replay_native_stale_cname_scope.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_stale_cname_scope.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/compare_resolver_sharing.py',
    'tools/reference/compare_resolver_stale.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-stale-cname-scope-inputs.json',
    'evidence/s05/resolver-stale-cname-scope-reference.json',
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
    'Cargo.toml',
    'crates/tdns-resolver/Cargo.toml',
    'crates/tdnsd/Cargo.toml',
    'Cargo.lock',
)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def fixture():
    spec, raw = original_inputs()
    require(INPUT.read_bytes() == raw, 'native stale CNAME scope input changed')
    reference = json.loads(ORIGINAL.read_bytes())
    validate_original(reference)
    return spec, reference


def sources():
    commit = os.environ.get('TDNS_STALE_CNAME_SOURCE_COMMIT') or subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    hashes = {path: sha(ROOT / path) for path in SOURCES}
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'native stale CNAME scope replay sources are uncommitted')
    validate_sources(commit, hashes)
    return commit, hashes


def validate_sources(commit, hashes, *, require_current=True):
    require(len(commit) == 40 and bytes.fromhex(commit)
            and set(hashes) == set(SOURCES)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, capture_output=True, check=False).returncode == 0,
            'native stale CNAME scope source identity changed')
    for path, digest in hashes.items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'native stale CNAME scope source changed: {path}')


def isolated():
    parent = os.environ.get('TDNS_STALE_CNAME_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'native stale CNAME scope requires an independent network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    routes6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({row['ifname'] for row in links} == {'lo'} and not routes and not routes6,
            'native stale CNAME scope namespace has another interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


def opt(address, source, scope):
    data = ecs_option(ipaddress.ip_address(address), source, scope)
    return b'\x00' + struct.pack('!HHIH', 41, 1232, 0, len(data)) + data


def query(spec, step, index):
    ident = spec['first_id'] + index
    return (struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1)
            + question_wire(spec['name']) + opt(step['address'], step['source'], 0))


def peer_reply(wire, spec, step, *, target_name=False):
    qname = spec['target'] if target_name else spec['name']
    parsed = packet_fields(wire.hex(), name=qname, response=False)
    ecs = parsed['ecs']
    require(ecs is not None and ecs[1] == step['source'],
            'native stale CNAME scope outbound ECS source changed')
    name, end = read_name(wire, 12)
    require(name == qname and wire[end:end + 4] == b'\x00\x01\x00\x01',
            'native stale CNAME scope peer question changed')
    address, source, _ = ecs
    if step.get('peer_kind') == 'cname' and not target_name:
        data = question_wire(spec['target'])[:-4]
        kind = 5
    else:
        value = (spec['target_address'] if target_name else step['peer_answer'])
        data = ipaddress.ip_address(value).packed
        kind = 1
    answer = b'\xc0\x0c' + struct.pack('!HHIH', kind, 1, step['peer_ttl'], len(data)) + data
    response = (wire[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 1)
                + wire[12:end + 4] + answer + opt(address, source, step['peer_scope']))
    typed = packet_fields(response.hex(), name=qname, ident=int.from_bytes(wire[:2], 'big'),
                          response=True)
    return response, {'qname': qname, 'query_ecs': ecs, 'response': typed}


def read_peer(peer, spec, step, *, target_name=False):
    wire, remote = peer.recvfrom(4096)
    require(remote[0] == '127.0.0.1' and 0 < remote[1] <= 65535,
            'native stale CNAME scope non-loopback peer request')
    reply, typed = peer_reply(wire, spec, step, target_name=target_name)
    peer.sendto(reply, remote)
    return {'request_hex': wire.hex(), 'response_hex': reply.hex(),
            'requester': f'{remote[0]}:{remote[1]}', 'typed': typed}


def read_client(client, spec, index):
    wire = client.recv(4096)
    parsed = packet_fields(wire.hex(), name=spec['name'],
                           ident=spec['first_id'] + index, response=True)
    return {'response_hex': wire.hex(), 'typed': parsed}


def capture(folder, binary, spec):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(PEER)
        peer.settimeout(4)
        route = target(peer, '127.0.0.1')
        route['ecs'] = True
        processes = []
        with daemon(peer, views=[{'clients': '0.0.0.0/0', 'default': route}],
                    processes=processes, max_ecs_v4=24, stale_secs=spec['stale_window'],
                    stale_wait_ms=spec['stale_wait_ms'],
                    stale_retry_secs=spec['expiry_reset_ttl'],
                    client_ms=spec['client_timeout_ms'],
                    worker_ms=spec['forwarder_timeout_ms']) as (_, address):
            with channel('127.0.0.31') as client, channel() as observer:
                client.connect(address)
                marker = b's05-stale-cname-scope'
                observer.sendto(marker, PEER)
                observed, source = peer.recvfrom(64)
                require(observed == marker and source == observer.getsockname(),
                        'native stale CNAME scope peer observer control failed')
                rows = []
                for index, step in enumerate(spec['steps']):
                    if 'wait_before_ms' in step:
                        time.sleep(step['wait_before_ms'] / 1000)
                    request = query(spec, step, index)
                    client.send(request)
                    peers = []
                    early = None
                    if index < 2:
                        peers.append(read_peer(peer, spec, step))
                        if step.get('peer_kind') == 'cname':
                            peers.append(read_peer(peer, spec, step, target_name=True))
                        reply = read_client(client, spec, index)
                    else:
                        deadline = time.monotonic() + 1.0
                        while True:
                            remaining = deadline - time.monotonic()
                            require(remaining > 0, 'native stale CNAME scope third request timed out')
                            ready, _, _ = select.select([client, peer], [], [], remaining)
                            require(ready, 'native stale CNAME scope third request silent')
                            if peer in ready:
                                wire, remote = peer.recvfrom(4096)
                                require(remote[0] == '127.0.0.1',
                                        'native stale CNAME scope third peer source changed')
                                time.sleep(spec['held_peer_ms'] / 1000)
                                early = bool(select.select([client], [], [], 0)[0])
                                if early:
                                    reply = read_client(client, spec, index)
                                answer, typed = peer_reply(wire, spec, step)
                                peer.sendto(answer, remote)
                                peers.append({'request_hex': wire.hex(), 'response_hex': answer.hex(),
                                              'requester': f'{remote[0]}:{remote[1]}', 'typed': typed})
                                if not early:
                                    reply = read_client(client, spec, index)
                                break
                            if client in ready:
                                early = True
                                reply = read_client(client, spec, index)
                                ready, _, _ = select.select([peer], [], [],
                                                             spec['held_peer_ms'] / 1000)
                                if ready:
                                    peers.append(read_peer(peer, spec, step))
                                break
                    rows.append({'id': step['id'], 'request_hex': request.hex(),
                                 'reply': reply, 'peer_requests': len(peers),
                                 'peers': peers, 'client_before_peer_reply': early})
                    ready, _, _ = select.select([peer], [], [], spec['quiet_ms'] / 1000)
                    rows[-1]['late_peer_request'] = bool(ready)
                    if ready:
                        wire, _ = peer.recvfrom(4096)
                        rows[-1]['late_peer_hex'] = wire.hex()
            require(len(processes) == 1, 'native stale CNAME scope daemon process missing')
        (folder / 'raw.json').write_text(json.dumps({'process_id': processes[0].pid,
                                                      'rows': rows}, indent=2) + '\n')
    normalized = []
    for row in rows:
        normalized.append({
            'id': row['id'], 'reply': row['reply']['typed'],
            'peer_requests': row['peer_requests'],
            'peers': [peer['typed'] for peer in row['peers']],
            'client_before_peer_reply': row['client_before_peer_reply'],
            'late_peer_request': row['late_peer_request'],
        })
    return {'rows': normalized, 'peer_observer_control': True,
            'direct_cache_state_observed': False}, processes[0].pid


def validate_result(result, spec, phase):
    def same_reply(actual, expected):
        return {**actual, 'ecs': list(actual['ecs']) if actual['ecs'] else None} == expected

    def same_peer(actual, expected):
        normalized = copy.deepcopy(actual)
        normalized['query_ecs'] = list(normalized['query_ecs'])
        normalized['response']['ecs'] = list(normalized['response']['ecs'])
        return normalized == expected

    def expected_peer(step, owner, kind, value):
        return {'qname': owner,
                'query_ecs': [step['address'], step['source'], 0],
                'response': {
                    'rcode': 0,
                    'answers': [{'owner': owner, 'type': kind,
                                 'ttl': step['peer_ttl'], 'data': value}],
                    'authority_types': [],
                    'ecs': [step['address'], step['source'], step['peer_scope']],
                }}

    require(phase in ('pre_fix', 'post_fix'), 'native stale CNAME scope phase changed')

    require(result['peer_observer_control'] is True
            and result['direct_cache_state_observed'] is False
            and len(result['rows']) == len(spec['steps']) == 3,
            'native stale CNAME scope result membership changed')
    for index, row in enumerate(result['rows']):
        require(row['id'] == spec['steps'][index]['id']
                and row['late_peer_request'] is False
                and row['peer_requests'] == len(row['peers'])
                and row['peer_requests'] <= 2,
                'native stale CNAME scope row identity or peer work changed')
    rows = result['rows']
    require([row['peer_requests'] for row in rows] == [1, 2, 1],
            'native stale CNAME scope peer work changed')
    require(rows[2]['client_before_peer_reply'] is (phase == 'pre_fix'),
            'native stale CNAME scope held reply ordering changed')
    expected_peers = (
        [expected_peer(spec['steps'][0], spec['name'], 1, spec['old_address'])],
        [expected_peer(spec['steps'][1], spec['name'], 5, spec['target']),
         expected_peer(spec['steps'][1], spec['target'], 1, spec['target_address'])],
        [expected_peer(spec['steps'][2], spec['name'], 1, spec['recovery_address'])],
    )
    require(all(len(row['peers']) == len(expected)
                and all(same_peer(actual, peer)
                        for actual, peer in zip(row['peers'], expected))
                for row, expected in zip(rows, expected_peers)),
            'native stale CNAME scope typed peer transcript changed')
    require(same_reply(rows[0]['reply'], {
        'rcode': 0, 'answers': [{'owner': spec['name'], 'type': 1,
                                'ttl': 1, 'data': spec['old_address']}],
        'authority_types': [], 'ecs': ['198.51.0.0', 16, 16],
    }), 'native stale CNAME scope prime reply changed')
    require(same_reply(rows[1]['reply'], {
        'rcode': 0, 'answers': [
            {'owner': spec['name'], 'type': 5, 'ttl': 0, 'data': spec['target']},
            {'owner': spec['target'], 'type': 1, 'ttl': 0,
             'data': spec['target_address']}],
        'authority_types': [], 'ecs': ['198.51.100.0', 24, 24],
    }), 'native stale CNAME scope zero-TTL CNAME reply changed')
    third = ({'ttl': 30, 'data': spec['old_address'], 'scope': 16}
             if phase == 'pre_fix' else
             {'ttl': spec['ttl'], 'data': spec['recovery_address'], 'scope': 24})
    require(same_reply(rows[2]['reply'], {
        'rcode': 0, 'answers': [{'owner': spec['name'], 'type': 1,
                                'ttl': third['ttl'], 'data': third['data']}],
        'authority_types': [], 'ecs': ['198.51.100.0', 24, third['scope']],
    }), ('native stale CNAME scope old broad fallback answer changed'
         if phase == 'pre_fix' else
         'native stale CNAME scope recovery scoped answer changed'))


def negative_controls(result, build, phase):
    controls = controls_for(phase)
    def reject(label, reason, change):
        bad = copy.deepcopy(result)
        change(bad)
        try:
            validate_result(bad, fixture()[0], phase)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'native stale CNAME scope control accepted: {label}')

    reject(controls[0], ('old broad fallback answer changed' if phase == 'pre_fix'
                         else 'recovery scoped answer changed'),
           lambda row: row['rows'][2]['reply']['answers'][0].__setitem__(
               'data', '192.0.2.77'))
    reject(controls[1], 'peer work changed',
           lambda row: row['rows'][1].__setitem__('peer_requests', 1))
    reject(controls[2], 'held reply ordering changed',
           lambda row: row['rows'][2].__setitem__('client_before_peer_reply', phase == 'post_fix'))
    reject(controls[3], 'result membership changed',
           lambda row: row.__setitem__('peer_observer_control', False))
    changed = copy.deepcopy(build['source_sha256'])
    changed[SOURCES[0]] = '0' * 64
    try:
        validate_sources(build['source_commit'], changed, require_current=False)
    except ValueError as error:
        require('source changed' in str(error),
                f'{controls[4]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'native stale CNAME scope control accepted: {controls[4]}')


def validate_report(report, *, require_current=True):
    spec, reference = fixture()
    build = report['provenance']
    phase = report.get('candidate_phase', 'pre_fix')
    require(report['case'] == spec['case']
            and report['path'] == '--resolver-config/udp'
            and build['source_committed'] is True
            and build['input_sha256'] == sha(INPUT)
            and build['original_reference_sha256'] == sha(ORIGINAL)
            and build['rustc_version'].startswith('rustc 1.99.1 ')
            and len(build['daemon_executable_sha256']) == 64
            and bytes.fromhex(build['daemon_executable_sha256'])
            and type(report['process_id']) is int and report['process_id'] > 0,
            'native stale CNAME scope provenance changed')
    validate_sources(build['source_commit'], build['source_sha256'],
                     require_current=require_current)
    validate_result(report['result'], spec, phase)
    negative_controls(report['result'], build, phase)
    require(report['original_peer_requests']
            == [row['peer_requests'] for row in reference['comparison']['rows']]
            and report['controls_rejected'] == list(controls_for(phase)),
            'native stale CNAME scope original work comparison changed')


def compare_independent(first_path, second_path, *, require_current=True):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate_report(first, require_current=require_current)
    validate_report(second, require_current=require_current)
    require(first.get('candidate_phase', 'pre_fix')
            == second.get('candidate_phase', 'pre_fix'),
            'native stale CNAME scope pair phase changed')
    controls = controls_for(first.get('candidate_phase', 'pre_fix'))
    require(first['process_id'] != second['process_id'],
            'native stale CNAME scope process reused')
    require(first['provenance']['daemon_executable_sha256']
            == second['provenance']['daemon_executable_sha256'],
            'native stale CNAME scope binary digest changed')
    left = copy.deepcopy(first)
    right = copy.deepcopy(second)
    left.pop('process_id')
    right.pop('process_id')
    require(left == right, 'native stale CNAME scope normalized outcomes differ')
    for label, field, reason in (
            (controls[5], 'daemon_executable_sha256', 'binary digest changed'),
            (controls[6], 'process_id', 'process reused')):
        bad = copy.deepcopy(second)
        if field == 'process_id':
            bad[field] = first[field]
        else:
            bad['provenance'][field] = '0' * 64
        try:
            if field == 'process_id':
                require(first['process_id'] != bad['process_id'],
                        'native stale CNAME scope process reused')
            else:
                require(first['provenance'][field] == bad['provenance'][field],
                        'native stale CNAME scope binary digest changed')
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'native stale CNAME scope control accepted: {label}')
    return {'case': first['case'], 'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'process_ids': [first['process_id'], second['process_id']],
            'first_sha256': sha(first_path), 'second_sha256': sha(second_path),
            'original_peer_requests': first['original_peer_requests'],
            'rust_peer_requests': [row['peer_requests'] for row in first['result']['rows']]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', nargs='?', type=Path)
    parser.add_argument('--check-sources', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--compare', nargs=2, type=Path)
    parser.add_argument('--historical', action='store_true')
    args = parser.parse_args()
    if args.check_sources:
        require(args.binary is None and args.report is None and args.compare is None,
                'native stale CNAME scope source check starts no daemon')
        print(sources()[0])
        return
    if args.report:
        require(args.binary is None and args.compare is None,
                'native stale CNAME scope report check starts no daemon')
        validate_report(json.loads(args.report.read_bytes()),
                        require_current=not args.historical)
        print(f'native stale CNAME scope report passed: {args.report}')
        return
    if args.compare:
        require(args.binary is None, 'native stale CNAME scope pair check starts no daemon')
        print(json.dumps(compare_independent(*args.compare,
                                             require_current=not args.historical), indent=2))
        return
    require(args.binary is not None and Path.cwd().resolve() == ROOT,
            'native stale CNAME scope capture needs daemon binary and repository root')
    isolated()
    require(not args.historical, 'native stale CNAME scope capture cannot be historical')
    phase = os.environ.get('TDNS_STALE_CNAME_PHASE', 'pre_fix')
    require(phase in ('pre_fix', 'post_fix'), 'native stale CNAME scope capture phase changed')
    spec, reference = fixture()
    run_root = ROOT / '.reference/native-stale-cname-scope-runs'
    run_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=run_root))
    try:
        result, process_id = capture(folder, args.binary, spec)
        commit, hashes = sources()
        report = {'case': spec['case'], 'path': '--resolver-config/udp',
                  'candidate_phase': phase,
                  'provenance': {'source_commit': commit, 'source_committed': True,
                                 'source_sha256': hashes,
                                 'daemon_executable_sha256': sha(args.binary),
                                 'rustc_version': subprocess.check_output(
                                     ['rustc', '+1.99.1', '--version'], text=True).strip(),
                                 'input_sha256': sha(INPUT),
                                 'original_reference_sha256': sha(ORIGINAL)},
                  'process_id': process_id, 'result': result,
                  'original_peer_requests': [row['peer_requests']
                                             for row in reference['comparison']['rows']],
                  'controls_rejected': list(controls_for(phase))}
        (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
        validate_report(report)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
