#!/usr/bin/env python3
"""Compare concurrent S05-VIEW-001/002 native daemon work with the frozen reference.

Capture only inside a fresh loopback-only network namespace. Raw DNS packets
stay under ignored .reference/native-view-atomic-runs/. The committed reports
contain typed observations and source provenance, not raw captures.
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
from policy_report_wire import read_name, record_sections
from replay_resolver_service import daemon, target


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-views-inputs.json'
REFERENCE = ROOT / 'evidence/s05/resolver-views-reference.json'
RUNS = ROOT / '.reference/native-view-atomic-runs'
SOURCES = (
    'tools/reference/capture_native_view_atomic.sh',
    'tools/reference/replay_native_view_atomic.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/policy_report_wire.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/compare_resolver_views.py',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/udp.rs',
    'crates/tdns-resolver/src/backend/diagnostics.rs',
    'crates/tdns-resolver/src/config.rs',
    'crates/tdns-resolver/src/lib.rs',
    'crates/tdns-resolver/src/reply.rs',
    'crates/tdns-cache/src/lib.rs',
    'crates/tdns-cache/src/ecs_cache.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/main.rs',
    'crates/tdns-wire/src/datagram.rs',
    'Cargo.toml',
    'Cargo.lock',
)
CONTROLS = (
    'cold route swapped with equal answers',
    'held misses did not overlap',
    'warm peer work introduced',
    'daemon process reused',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture():
    raw = INPUT.read_bytes()
    spec = json.loads(raw)
    original = json.loads(REFERENCE.read_bytes())
    require(original['input_sha256'] == hashlib.sha256(raw).hexdigest()
            and len(spec['trials']) == len(original['trials']) == 3
            and [row['scenario'] for row in spec['trials']] ==
            [row['scenario'] for row in original['trials']]
            and spec['clients'] == ['127.0.0.31', '127.0.0.32']
            and spec['peers'] == ['127.0.0.11:53011', '127.0.0.12:53012'],
            'frozen S05 view fixture identity differs')
    return spec, original


def isolated_namespace():
    parent = os.environ.get('TDNS_VIEW_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'native view capture requires a distinct network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    v4 = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    v6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({row['ifname'] for row in links} == {'lo'} and not v4 and not v6,
            'native view namespace has an external interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


def question(spec):
    return (b''.join(bytes([len(label)]) + label.encode('ascii')
                     for label in spec['name'].split('.')) + b'\0\0\1\0\1')


def client_query(spec, view):
    return struct.pack('!6H', spec['first_id'] + view, 0x0100, 1, 0, 0, 0) + question(spec)


def peer_request(packet, remote, spec, view):
    ident, flags, qd, an, ns, ar = struct.unpack_from('!6H', packet)
    name, end = read_name(packet, 12)
    answers, authorities, additionals = record_sections(packet)
    require((flags, qd, an, ns, ar) == (0x0100, 1, 0, 0, 1)
            and name == spec['name'] and packet[12:end + 4] == question(spec)
            and not answers and not authorities and len(additionals) == 1
            and additionals[0].owner == '' and additionals[0].kind == 41
            and additionals[0].dns_class == spec['udp_limit']
            and additionals[0].ttl == 0x8000 and additionals[0].data == b''
            and remote[0] == '127.0.0.1',
            f'view {view} cold peer query differs')
    return ident, packet[12:end + 4]


def peer_answer(ident, wire_question, address, ttl):
    answer = (b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, ttl, 4)
              + ipaddress.IPv4Address(address).packed)
    return struct.pack('!6H', ident, 0x8180, 1, 1, 0, 0) + wire_question + answer


def client_reply(packet, spec, view):
    ident, flags, qd, an, ns, ar = struct.unpack_from('!6H', packet)
    name, end = read_name(packet, 12)
    answers, authorities, additionals = record_sections(packet)
    require(ident == spec['first_id'] + view and flags == 0x8180
            and (qd, an, ns, ar) == (1, 1, 0, 0)
            and name == spec['name'] and packet[12:end + 4] == question(spec)
            and len(answers) == 1 and not authorities and not additionals
            and answers[0].owner == spec['name'] and answers[0].kind == 1
            and answers[0].dns_class == 1 and len(answers[0].data) == 4,
            f'view {view} client reply differs')
    return {'address': str(ipaddress.IPv4Address(answers[0].data)),
            'ttl': answers[0].ttl, 'rcode': flags & 0xF,
            'ad': bool(flags & 0x20), 'cd': bool(flags & 0x10)}


def capture_trial(spec, trial, folder):
    peers = []
    clients = []
    process = []
    raw = {'scenario': trial['scenario'], 'events': []}
    def trace(kind, view, wire):
        raw['events'].append({'kind': kind, 'view': view, 'wire_hex': wire.hex()})
    try:
        for endpoint in spec['peers']:
            ip, port = endpoint.rsplit(':', 1)
            peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            peer.bind((ip, int(port)))
            peers.append(peer)
        for index, peer in enumerate(peers):
            marker = bytes([0x50 + index])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
                control.bind(('127.0.0.1', 0))
                control.sendto(marker, peer.getsockname())
                packet, remote = peer.recvfrom(32)
                require(packet == marker and remote == control.getsockname(),
                        'view peer observer positive control failed')
        views = [{'clients': f'{source}/32', 'default': target(peer, '127.0.0.1')}
                 for source, peer in zip(spec['clients'], peers, strict=True)]
        with daemon(peers[0], views=views, processes=process) as (_unused, listener):
            for source in spec['clients']:
                client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                client.bind((source, 0))
                client.connect(listener)
                clients.append(client)
            held = {}
            for position, view in enumerate(trial['order']):
                wire = client_query(spec, view)
                trace('cold_query', view, wire)
                clients[view].send(wire)
                ready, _, _ = select.select([*peers, *clients], [], [], 4)
                require(peers[view] in ready and all(client not in ready for client in clients),
                        'held view miss did not reach its assigned peer')
                packet, remote = peers[view].recvfrom(4096)
                trace('cold_peer_query', view, packet)
                held[view] = (remote, *peer_request(packet, remote, spec, view))
                if position == 0:
                    require(not select.select([peers[1 - view], *clients], [], [], 0.02)[0],
                            'first held view answered or crossed to second peer')
            require(len(held) == 2, 'held view misses did not overlap')
            for view in range(2):
                remote, ident, wire_question = held[view]
                wire = peer_answer(ident, wire_question, trial['addresses'][view], spec['ttl'])
                trace('cold_peer_reply', view, wire)
                peers[view].sendto(wire, remote)
            cold = []
            for view in range(2):
                ready, _, _ = select.select([clients[view], *peers], [], [], 4)
                require(clients[view] in ready and all(peer not in ready for peer in peers),
                        'cold view reply missing or extra peer work')
                wire = clients[view].recv(4096)
                trace('cold_reply', view, wire)
                cold.append(client_reply(wire, spec, view))
            time.sleep(spec['warm_settle_ms'] / 1000)
            warm = []
            for view in range(2):
                wire = client_query(spec, view)
                trace('warm_query', view, wire)
                clients[view].send(wire)
                ready, _, _ = select.select([clients[view], *peers], [], [], 4)
                require(clients[view] in ready and all(peer not in ready for peer in peers),
                        'warm view reply missing or reached a peer')
                wire = clients[view].recv(4096)
                trace('warm_reply', view, wire)
                warm.append(client_reply(wire, spec, view))
            require(not select.select(peers, [], [], spec['quiet_ms'] / 1000)[0],
                    'late warm view peer work')
    finally:
        for client in clients:
            client.close()
        for peer in peers:
            peer.close()
    require(len(process) == 1, 'view daemon process observer missing')
    (folder / f"{trial['scenario']}.json").write_text(json.dumps(raw, indent=2) + '\n')
    result = {'case': trial['case'], 'scenario': trial['scenario'],
              'send_order': trial['order'], 'overlap': True,
              'peer_by_view': spec['peers'], 'peer_sources': ['127.0.0.1'] * 2,
              'cold': cold, 'warm': warm, 'cold_peer_requests': [1, 1],
              'warm_peer_requests': [0, 0], 'late_peer_request': False,
              'cache_record_observed': False, 'peer_observer_control': True}
    return result, process[0].pid


def expected(spec, original, result):
    require(len(result) == len(spec['trials']), 'native view trial count differs')
    for row, trial, reference in zip(result, spec['trials'], original['trials'], strict=True):
        require(row['case'] == trial['case'] == reference['case']
                and row['scenario'] == trial['scenario'] == reference['scenario']
                and row['send_order'] == trial['order'] == reference['send_order'],
                f"{trial['scenario']}: trial identity differs")
        require(row['overlap'] is True, 'held misses did not overlap')
        require(row['peer_by_view'] == spec['peers']
                and row['peer_sources'] == ['127.0.0.1'] * 2,
                'cold route attribution differs')
        require(row['cold_peer_requests'] == [1, 1],
                'cold peer work differs')
        require(row['warm_peer_requests'] == [0, 0]
                and row['late_peer_request'] is False,
                'warm peer work differs')
        require(row['cache_record_observed'] is False
                and row['peer_observer_control'] is True,
                'view observer status differs')
        for phase in ('cold', 'warm'):
            require(len(row[phase]) == 2, 'native view client count differs')
            for view, observed in enumerate(row[phase]):
                require(observed['address'] == trial['addresses'][view]
                        and observed['rcode'] == 0
                        and observed['ad'] is False and observed['cd'] is False
                        and type(observed['ttl']) is int
                        and 0 < observed['ttl'] <= spec['ttl'],
                        f"{trial['scenario']}: {phase} answer differs")


def comparison(original, result):
    return [dict(scenario=row['scenario'],
                 original_cold_cache_missing_view_by_capture=reference['cold_cache_missing_view_by_capture'],
                 original_warm_peer_requests_by_capture=reference['warm_peer_requests_by_capture'],
                 rust_warm_peer_requests=row['warm_peer_requests'],
                 rust_direct_cache_record='unobserved')
            for row, reference in zip(result, original['trials'], strict=True)]


def controls(spec, original, result):
    mutations = []
    swapped = copy.deepcopy(result)
    swapped[0]['peer_by_view'].reverse()
    mutations.append(swapped)
    no_overlap = copy.deepcopy(result)
    no_overlap[0]['overlap'] = False
    mutations.append(no_overlap)
    warm = copy.deepcopy(result)
    warm[0]['warm_peer_requests'][1] = 1
    mutations.append(warm)
    reasons = ('cold route attribution differs', 'held misses did not overlap',
               'warm peer work differs')
    for label, changed, reason in zip(CONTROLS[:3], mutations, reasons, strict=True):
        try:
            expected(spec, original, changed)
        except ValueError as error:
            require(reason in str(error),
                    f'native view control {label} failed for wrong reason: {error}')
        else:
            raise ValueError(f'native view negative control accepted: {label}')


def provenance(binary):
    commit = os.environ.get('TDNS_VIEW_SOURCE_COMMIT') or subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    source = {path: sha(ROOT / path) for path in SOURCES}
    committed = True
    for path, digest in source.items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        if blob.returncode != 0 or hashlib.sha256(blob.stdout).hexdigest() != digest:
            committed = False
            break
    return {'source_commit': commit, 'source_committed': committed,
            'source_sha256': source, 'daemon_executable_sha256': sha(binary),
            'rustc_version': subprocess.check_output(['rustc', '+1.99.1', '--version'],
                                                     text=True).strip(),
            'input_sha256': sha(INPUT), 'original_reference_sha256': sha(REFERENCE)}


def validate_report(report, *, require_current=True):
    spec, original = fixture()
    build = report['provenance']
    commit = build['source_commit']
    require(report['case'] == 'S05-VIEW-001/002'
            and report['path'] == '--resolver-config/udp'
            and build['source_committed'] is True
            and build['input_sha256'] == sha(INPUT)
            and build['original_reference_sha256'] == sha(REFERENCE)
            and build['rustc_version'].startswith('rustc 1.99.1 ')
            and len(commit) == 40 and bytes.fromhex(commit)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False, capture_output=True).returncode == 0
            and len(build['daemon_executable_sha256']) == 64
            and bytes.fromhex(build['daemon_executable_sha256'])
            and (set(build['source_sha256']) == set(SOURCES)
                 if require_current else
                 set(build['source_sha256']) in (
                     set(SOURCES),
                     set(SOURCES) - {'crates/tdns-resolver/src/backend/udp.rs'})),
            'native view identity or provenance differs')
    for path, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'native view candidate source changed: {path}')
    require(len(report['process_ids']) == len(spec['trials']) == 3
            and len(set(report['process_ids'])) == 3,
            'native view process identity differs')
    expected(spec, original, report['results'])
    controls(spec, original, report['results'])
    require(report['reference_comparison'] == comparison(original, report['results'])
            and report['controls_rejected'] == list(CONTROLS),
            'native view comparison or controls differ')


def compare_independent(first_path, second_path, *, require_current=True):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate_report(first, require_current=require_current)
    validate_report(second, require_current=require_current)
    require(len(set(first['process_ids'] + second['process_ids'])) == 6,
            'native view independent process reused')
    a = {key: value for key, value in first.items() if key != 'process_ids'}
    b = {key: value for key, value in second.items() if key != 'process_ids'}
    require(a == b, 'native view independent observations differ')
    reused = copy.deepcopy(second)
    reused['process_ids'][0] = first['process_ids'][0]
    try:
        require(len(set(first['process_ids'] + reused['process_ids'])) == 6,
                'native view independent process reused')
    except ValueError as error:
        require('native view independent process reused' in str(error),
                f'native view process-reuse control failed for wrong reason: {error}')
    else:
        raise ValueError('native view process-reuse control accepted')
    return {'case': first['case'], 'first_sha256': sha(first_path),
            'second_sha256': sha(second_path),
            'process_ids': first['process_ids'] + second['process_ids'],
            'controls_rejected': list(CONTROLS)}


def check_sources():
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    for path in SOURCES:
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == sha(ROOT / path),
                f'native view replay source is not committed: {path}')
    print(commit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', nargs='?', help='tdnsd executable for isolated capture')
    parser.add_argument('--check-sources', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--historical-report', type=Path)
    parser.add_argument('--compare', nargs=2, type=Path, metavar=('FIRST', 'SECOND'))
    args = parser.parse_args()
    if args.check_sources:
        require(args.binary is None and args.report is None and args.compare is None
                and args.historical_report is None,
                'source check does not capture')
        check_sources()
        return
    if args.report:
        require(args.binary is None and args.compare is None
                and args.historical_report is None, 'offline report does not capture')
        validate_report(json.loads(args.report.read_bytes()))
        print('Committed native view candidate evidence verified offline.')
        return
    if args.historical_report:
        require(args.binary is None and args.compare is None,
                'historical report does not capture')
        validate_report(json.loads(args.historical_report.read_bytes()), require_current=False)
        print('Historical native view candidate evidence verified offline.')
        return
    if args.compare:
        require(args.binary is None and args.historical_report is None,
                'independent comparison does not capture')
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    require(args.binary is not None and Path.cwd().resolve() == ROOT,
            'capture requires daemon executable and repository cwd')
    isolated_namespace()
    binary = Path(args.binary).resolve()
    require(binary.is_file(), 'native view daemon executable missing')
    spec, original = fixture()
    RUNS.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=RUNS))
    try:
        observations = [capture_trial(spec, trial, folder) for trial in spec['trials']]
        results, ids = zip(*observations, strict=True)
        report = {'case': 'S05-VIEW-001/002', 'path': '--resolver-config/udp',
                  'provenance': provenance(binary), 'process_ids': list(ids),
                  'results': list(results),
                  'reference_comparison': comparison(original, results),
                  'controls_rejected': []}
        expected(spec, original, report['results'])
        controls(spec, original, report['results'])
        report['controls_rejected'] = list(CONTROLS)
        (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
        if report['provenance']['source_committed']:
            validate_report(report)
        else:
            print('provisional native view report: replay source uncommitted', file=sys.stderr)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
