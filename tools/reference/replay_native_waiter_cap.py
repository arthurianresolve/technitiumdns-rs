#!/usr/bin/env python3
"""Replay the original three-caller waiter schedule through an isolated Rust daemon."""

import argparse
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import time

from compare_policy_lists import require
from compare_resolver_waiter_cap import (
    dns_packet, query as validate_query, validate_reference,
)
from replay_resolver_service import channel, daemon, target


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-waiter-cap-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-waiter-cap-reference.json'
NATIVE = ROOT / 'evidence/s05/resolver-waiter-cap-native-inputs.json'
SOURCES = (
    'tools/reference/capture_native_waiter_cap.sh',
    'tools/reference/replay_native_waiter_cap.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_waiter_cap.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-waiter-cap-inputs.json',
    'evidence/s05/resolver-waiter-cap-reference.json',
    'evidence/s05/resolver-waiter-cap-native-inputs.json',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/child.rs',
    'crates/tdns-resolver/src/backend/diagnostics.rs',
    'crates/tdns-resolver/src/backend/udp.rs',
    'crates/tdns-resolver/src/config.rs',
    'crates/tdns-resolver/src/lib.rs',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/reply.rs',
    'crates/tdns-cache/src/ecs_cache.rs',
    'crates/tdns-cache/src/lib.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/main.rs',
    'crates/tdns-engine/src/lib.rs',
    'crates/tdns-transport/src/ingress.rs',
    'crates/tdns-transport/src/egress.rs',
    'crates/tdns-wire/src/datagram.rs',
    'Cargo.toml',
    'crates/tdns-resolver/Cargo.toml',
    'crates/tdnsd/Cargo.toml',
    'crates/tdns-engine/Cargo.toml',
    'crates/tdns-transport/Cargo.toml',
    'Cargo.lock',
)
CONTROLS = (
    'held caller outcome changed',
    'peer work changed',
    'first answer changed',
    'warm answer changed',
    'source digest changed',
    'daemon binary digest changed',
    'daemon process reused',
)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def wire_sha(wire):
    return hashlib.sha256(wire).hexdigest()


def peer_query_body_sha(native, *, dnssec_ok):
    original = bytes.fromhex(native['client_queries_hex'][0])
    require(original[-6:-2] == b'\0\0\0\0'
            and wire_sha(original[2:]) == native['peer_query_body_sha256'],
            'native waiter pinned original peer query body differs')
    if dnssec_ok:
        original = original[:-6] + b'\0\0\x80\0' + original[-2:]
    return wire_sha(original[2:])


def fixture():
    spec = json.loads(INPUT.read_bytes())
    original = json.loads(ORIGINAL.read_bytes())
    validate_reference(original)
    native = json.loads(NATIVE.read_bytes())
    require(native['case'] == spec['case']
            and native['candidate_client_ms'] == 2900
            and spec['client_timeout_ms'] == 3000
            and native['original_reference_sha256'] == sha(ORIGINAL)
            and native['original_raw_process_ids'] == original['processes']
            and len(native['original_raw_jsonl_sha256']) == 2
            and len(native['client_queries_hex']) == len(native['client_query_sha256']) == 4,
            'native waiter original fixture identity changed')
    for index, (text, digest) in enumerate(zip(native['client_queries_hex'],
                                               native['client_query_sha256'])):
        wire = bytes.fromhex(text)
        require(wire_sha(wire) == digest, 'native waiter client query hash changed')
        validate_query(wire, spec['name'], spec['first_id'] + index,
                       spec['udp_limit'])
    reply_body = bytes.fromhex(native['peer_reply_body_hex'])
    require(wire_sha(reply_body) == native['peer_reply_body_sha256']
            and len(native['peer_query_body_sha256']) == 64,
            'native waiter peer reply hash changed')
    response = b'\x00\x01' + reply_body
    _, (answers, authorities, additions) = dns_packet(
        response, spec['name'], 1, response=True)
    require(len(answers) == 1 and not authorities and len(additions) == 1
            and answers[0].kind == 1 and answers[0].ttl == spec['ttl']
            and answers[0].data == ipaddress.IPv4Address(spec['answer']).packed,
            'native waiter peer reply contents changed')
    return spec, original, native


def validate_sources(commit, hashes, *, require_current=True):
    require(len(commit) == 40 and bytes.fromhex(commit)
            and set(hashes) == set(SOURCES)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, capture_output=True, check=False).returncode == 0,
            'native waiter source identity changed')
    for path, digest in hashes.items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0 and wire_sha(blob.stdout) == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'native waiter source changed: {path}')


def sources():
    commit = os.environ.get('TDNS_NATIVE_WAITER_SOURCE_COMMIT') or subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'native waiter replay sources are uncommitted')
    hashes = {path: sha(ROOT / path) for path in SOURCES}
    validate_sources(commit, hashes)
    return commit, hashes


def isolated():
    parent = os.environ.get('TDNS_NATIVE_WAITER_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'native waiter replay requires an independent network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    routes6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({item['ifname'] for item in links} == {'lo'} and not routes and not routes6,
            'native waiter namespace has another interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


def record(folder, event, **values):
    with (folder / 'raw.jsonl').open('a') as output:
        output.write(json.dumps({'event': event, **values}) + '\n')


def client_result(client, spec, index, folder):
    try:
        wire = client.recv(4096)
    except OSError as error:
        record(folder, f'client/{index}/error', category=type(error).__name__)
        return {'kind': 'error', 'category': type(error).__name__, 'wire_hex': None}
    record(folder, f'client/{index}/response', wire_hex=wire.hex())
    flags, (answers, authorities, additions) = dns_packet(
        wire, spec['name'], spec['first_id'] + index, response=True)
    address = None
    ttl = None
    if len(answers) == 1 and answers[0].kind == 1 and len(answers[0].data) == 4:
        address = str(ipaddress.IPv4Address(answers[0].data))
        ttl = answers[0].ttl
    return {'kind': 'response', 'rcode': flags & 15,
            'address': address, 'ttl': ttl,
            'answer_count': len(answers), 'authority_count': len(authorities),
            'additional_count': len(additions), 'wire_hex': wire.hex()}


def capture(folder, binary, spec, native):
    peer_ip, peer_port = spec['peer'].rsplit(':', 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind((peer_ip, int(peer_port)))
        peer.settimeout(4)
        route = target(peer, '127.0.0.1')
        processes = []
        with daemon(peer, views=[{'clients': '127.0.0.1/32', 'default': route}],
                    processes=processes, workers=1, queue=50, waiters=256,
                    client_ms=native['candidate_client_ms'],
                    worker_ms=spec['forwarder_timeout_ms']) as (_, address):
            with channel() as observer, channel() as first, channel() as second, \
                    channel() as third, channel() as warm:
                clients = [first, second, third]
                for client in [*clients, warm]:
                    client.connect(address)
                marker = b's05-waiter-observer'
                observer.sendto(marker, peer.getsockname())
                observed, source = peer.recvfrom(128)
                require(observed == marker and source == observer.getsockname(),
                        'native waiter peer observer control failed')
                for index, client in enumerate(clients):
                    wire = bytes.fromhex(native['client_queries_hex'][index])
                    record(folder, f'client/{index}/query', wire_hex=wire.hex())
                    client.send(wire)
                upstream, remote = peer.recvfrom(4096)
                record(folder, 'peer/query', wire_hex=upstream.hex(),
                       requester=f'{remote[0]}:{remote[1]}')
                require(remote[0] == '127.0.0.1',
                        'native waiter peer source changed')
                validate_query(upstream, spec['name'], int.from_bytes(upstream[:2], 'big'),
                               spec['udp_limit'], peer=True)
                _, (_, _, options) = dns_packet(
                    upstream, spec['name'], int.from_bytes(upstream[:2], 'big'),
                    response=False)
                require(len(options) == 1 and options[0].owner == ''
                        and options[0].kind == 41
                        and options[0].dns_class == spec['udp_limit']
                        and options[0].ttl == 0x8000,
                        'native waiter peer DNSSEC OK differs')
                peer_body_sha = wire_sha(upstream[2:])
                peer_reply = upstream[:2] + bytes.fromhex(native['peer_reply_body_hex'])
                time.sleep(spec['hold_ms'] / 1000)
                ready, _, _ = select.select([peer, *clients], [], [], 0)
                held = {'client_sockets_without_reply': sum(client not in ready
                                                            for client in clients),
                        'additional_peer_datagrams': peer in ready,
                        'peer_requests': 1}
                record(folder, 'held', **held)
                record(folder, 'peer/response', wire_hex=peer_reply.hex())
                peer.sendto(peer_reply, remote)
                results = [client_result(client, spec, index, folder)
                           for index, client in enumerate(clients)]
                warm_query = bytes.fromhex(native['client_queries_hex'][3])
                record(folder, 'client/3/query', wire_hex=warm_query.hex())
                warm.send(warm_query)
                warm_result = client_result(warm, spec, 3, folder)
                late, _, _ = select.select([peer, *clients, warm], [], [],
                                           spec['quiet_ms'] / 1000)
                late_peer = peer in late
                late_client = [index for index, client in enumerate([*clients, warm])
                               if client in late]
                record(folder, 'quiet', late_peer_datagrams=int(late_peer),
                       late_client_indices=late_client)
            require(len(processes) == 1, 'native waiter daemon process missing')
            daemon_pid = processes[0].pid
    raw = {'client_queries_hex': native['client_queries_hex'],
           'peer_query_hex': upstream.hex(), 'peer_response_hex': peer_reply.hex(),
           'held': held, 'client': results, 'warm': warm_result,
           'late_peer_datagrams': int(late_peer),
           'late_client_indices': late_client}
    (folder / 'raw.json').write_text(json.dumps(raw, indent=2) + '\n')
    for value in [*results, warm_result]:
        value.pop('wire_hex', None)
    return {'held': held, 'client': results, 'warm': warm_result,
            'late_peer_datagrams': int(late_peer),
            'late_client_indices': late_client,
            'peer_query_body_sha256': peer_body_sha,
            'peer_response_body_sha256': wire_sha(peer_reply[2:]),
            'peer_observer_control': True,
            'direct_task_map_observed': False,
            'direct_waiter_attachment_observed': False,
            'direct_cache_state_observed': False}, daemon_pid


def validate_result(result, spec, native, *, require_current=True, expected_do=None):
    if expected_do is None:
        expected_do = require_current
    require(result['peer_observer_control'] is True
            and result['direct_task_map_observed'] is False
            and result['direct_waiter_attachment_observed'] is False
            and result['direct_cache_state_observed'] is False
            and result['peer_query_body_sha256'] == peer_query_body_sha(
                native, dnssec_ok=expected_do)
            and result['peer_response_body_sha256'] == native['peer_reply_body_sha256'],
            'native waiter peer packet or observation boundary changed')
    require(result['held'] == {'client_sockets_without_reply': 3,
                              'additional_peer_datagrams': False,
                              'peer_requests': 1}
            and result['late_peer_datagrams'] == 0
            and result['late_client_indices'] == [],
            'native waiter held caller outcome or peer work changed')
    require(len(result['client']) == 3, 'native waiter client membership changed')
    for value in [*result['client'], result['warm']]:
        require(value['kind'] == 'response' and value['rcode'] == 0
                and value['address'] == spec['answer']
                and type(value['ttl']) is int and 0 <= value['ttl'] <= spec['ttl']
                and value['answer_count'] == 1
                and value['authority_count'] == 0
                and value['additional_count'] == 1,
                'native waiter client answer changed')


def negative_controls(result, spec, native, *, require_current=True, expected_do=None):
    checks = []
    changes = [
        (CONTROLS[0], 'held caller outcome or peer work changed',
         lambda value: value['held'].__setitem__(
            'client_sockets_without_reply', 2)),
        (CONTROLS[1], 'held caller outcome or peer work changed',
         lambda value: value['held'].__setitem__('peer_requests', 2)),
        (CONTROLS[2], 'client answer changed',
         lambda value: value['client'][0].__setitem__('address', '192.0.2.74')),
        (CONTROLS[3], 'client answer changed',
         lambda value: value['warm'].__setitem__('address', '192.0.2.74')),
    ]
    for label, reason, change in changes:
        altered = copy.deepcopy(result)
        change(altered)
        try:
            validate_result(altered, spec, native, require_current=require_current,
                            expected_do=expected_do)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
            checks.append(label)
        else:
            raise ValueError(f'native waiter control accepted: {label}')
    return checks


def validate_report(report, *, require_current=True, expected_do=None):
    spec, _, native = fixture()
    build = report['provenance']
    require(report['case'] == spec['case'] and report['path'] == '--resolver-config/udp'
            and build['source_committed'] is True
            and build['input_sha256'] == sha(INPUT)
            and build['native_input_sha256'] == sha(NATIVE)
            and build['original_reference_sha256'] == sha(ORIGINAL)
            and build['candidate_client_ms'] == native['candidate_client_ms']
            and build['original_client_timeout_ms'] == spec['client_timeout_ms']
            and build['rustc_version'].startswith('rustc 1.99.1 ')
            and len(build['daemon_executable_sha256']) == 64
            and bytes.fromhex(build['daemon_executable_sha256'])
            and type(report['daemon_process_id']) is int
            and report['daemon_process_id'] > 0
            and type(report['runner_process_id']) is int
            and report['runner_process_id'] > 0,
            'native waiter provenance changed')
    validate_sources(build['source_commit'], build['source_sha256'],
                     require_current=require_current)
    validate_result(report['result'], spec, native, require_current=require_current,
                    expected_do=expected_do)
    require(negative_controls(report['result'], spec, native,
                              require_current=require_current,
                              expected_do=expected_do) == list(CONTROLS[:4])
            and report['controls_rejected'] == list(CONTROLS[:4]),
            'native waiter control list changed')


def pair_identity(first, second):
    require(first['daemon_process_id'] != second['daemon_process_id']
            and first['runner_process_id'] != second['runner_process_id'],
            'native waiter process reused')
    require(first['provenance']['daemon_executable_sha256']
            == second['provenance']['daemon_executable_sha256'],
            'native waiter binary digest changed')
    require(first['provenance'] == second['provenance'],
            'native waiter source provenance changed')


def compare_independent(first_path, second_path, *, require_current=True, expected_do=None):
    first = json.loads(Path(first_path).read_bytes())
    second = json.loads(Path(second_path).read_bytes())
    spec, original, native = fixture()
    validate_report(first, require_current=require_current, expected_do=expected_do)
    validate_report(second, require_current=require_current, expected_do=expected_do)
    pair_identity(first, second)
    left = copy.deepcopy(first['result'])
    right = copy.deepcopy(second['result'])
    for report in (left, right):
        for value in [*report['client'], report['warm']]:
            value['ttl'] = 'bounded'
    require(left == right, 'native waiter normalized outcomes differ')
    controls = list(CONTROLS[:4])
    changed = copy.deepcopy(second)
    changed['provenance']['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        validate_report(changed)
    except ValueError as error:
        require('source changed' in str(error),
                f'{CONTROLS[4]} rejected for wrong reason: {error}')
        controls.append(CONTROLS[4])
    else:
        raise ValueError(f'native waiter control accepted: {CONTROLS[4]}')
    changed = copy.deepcopy(second)
    changed['provenance']['daemon_executable_sha256'] = '0' * 64
    try:
        pair_identity(first, changed)
    except ValueError as error:
        require('binary digest changed' in str(error),
                f'{CONTROLS[5]} rejected for wrong reason: {error}')
        controls.append(CONTROLS[5])
    else:
        raise ValueError(f'native waiter control accepted: {CONTROLS[5]}')
    changed = copy.deepcopy(second)
    changed['daemon_process_id'] = first['daemon_process_id']
    try:
        pair_identity(first, changed)
    except ValueError as error:
        require('process reused' in str(error),
                f'{CONTROLS[6]} rejected for wrong reason: {error}')
        controls.append(CONTROLS[6])
    else:
        raise ValueError(f'native waiter control accepted: {CONTROLS[6]}')
    return {'case': first['case'], 'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'original_peer_query_body_sha256': native['peer_query_body_sha256'],
            'rust_peer_query_body_sha256': first['result']['peer_query_body_sha256'],
            'daemon_process_ids': [first['daemon_process_id'], second['daemon_process_id']],
            'runner_process_ids': [first['runner_process_id'], second['runner_process_id']],
            'first_sha256': sha(first_path), 'second_sha256': sha(second_path),
            'controls_rejected': controls,
            'original_bounded_shared_outcome':
                original['comparison']['bounded_shared_outcome_observed'],
            'rust_bounded_shared_outcome':
                all(value['address'] == spec['answer']
                    for value in [*first['result']['client'], first['result']['warm']]),
            'original_direct_waiter_attachment_observed':
                original['comparison']['direct_waiter_attachment_observed'],
            'rust_direct_waiter_attachment_observed':
                first['result']['direct_waiter_attachment_observed'],
            'original_saturation_threshold_observed': False,
            'rust_saturation_threshold_observed': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', nargs='?', type=Path)
    parser.add_argument('--check-sources', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--compare', nargs=2, type=Path)
    args = parser.parse_args()
    if args.check_sources:
        require(args.binary is None and args.report is None and args.compare is None,
                'native waiter source check starts no daemon')
        print(sources()[0])
        return
    if args.report:
        require(args.binary is None and args.compare is None,
                'native waiter report check starts no daemon')
        validate_report(json.loads(args.report.read_bytes()))
        print(f'native waiter report passed: {args.report}')
        return
    if args.compare:
        require(args.binary is None, 'native waiter pair check starts no daemon')
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    require(args.binary is not None and Path.cwd().resolve() == ROOT,
            'native waiter capture needs daemon binary and repository root')
    isolated()
    spec, _, native = fixture()
    folder = Path(tempfile.mkdtemp(prefix='run.',
                                   dir=ROOT / '.reference/native-waiter-cap-runs'))
    try:
        result, daemon_pid = capture(folder, args.binary, spec, native)
        commit, hashes = sources()
        report = {'case': spec['case'], 'path': '--resolver-config/udp',
                  'provenance': {'source_commit': commit, 'source_committed': True,
                                 'source_sha256': hashes,
                                 'daemon_executable_sha256': sha(args.binary),
                                 'rustc_version': subprocess.check_output(
                                     ['rustc', '+1.99.1', '--version'], text=True).strip(),
                                 'input_sha256': sha(INPUT),
                                 'native_input_sha256': sha(NATIVE),
                                 'original_reference_sha256': sha(ORIGINAL),
                                 'candidate_client_ms': native['candidate_client_ms'],
                                 'original_client_timeout_ms': spec['client_timeout_ms']},
                  'runner_process_id': os.getpid(),
                  'daemon_process_id': daemon_pid, 'result': result,
                  'controls_rejected': list(CONTROLS[:4])}
        (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
        validate_report(report)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
