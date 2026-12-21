#!/usr/bin/env python3
"""Replay the frozen S05-CACHE-ADMISSION-002 TTL-zero refresh on tdnsd.

Capture only inside a fresh loopback-only namespace. Raw DNS packets remain
ignored under .reference; commit only source-bound typed comparisons.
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
from compare_resolver_stale import packets
from compare_resolver_stale_zero_ttl import validate_reference
from policy_report_wire import record_sections
from replay_resolver_service import channel, daemon, send


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-stale-zero-ttl-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-stale-zero-ttl-reference.json'
SOURCES = (
    'tools/reference/capture_native_stale_zero_ttl.sh',
    'tools/reference/replay_native_stale_zero_ttl.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_stale_zero_ttl.py',
    'tools/reference/compare_resolver_stale.py',
    'tools/reference/compare_resolver_sharing.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-stale-zero-ttl-inputs.json',
    'evidence/s05/resolver-stale-zero-ttl-reference.json',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/child.rs',
    'crates/tdns-resolver/src/backend/diagnostics.rs',
    'crates/tdns-resolver/src/backend/udp.rs',
    'crates/tdns-resolver/src/config.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/reply.rs',
    'crates/tdns-resolver/src/lib.rs',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/main.rs',
    'crates/tdns-wire/src/datagram.rs',
    'Cargo.toml',
    'crates/tdns-resolver/Cargo.toml',
    'crates/tdnsd/Cargo.toml',
    'Cargo.lock',
)
CONTROLS = (
    'zero-TTL first answer changed',
    'next answer changed',
    'next peer request removed',
    'refresh peer TTL changed',
    'daemon source digest changed',
    'daemon process reused',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def original():
    raw = INPUT.read_bytes()
    spec = json.loads(raw)
    report = json.loads(ORIGINAL.read_bytes())
    validate_reference(report, spec, raw)
    return spec, report


def query(spec, ident):
    name = b''.join(bytes([len(part)]) + part.encode('ascii')
                    for part in spec['name'].split('.')) + b'\0'
    question = name + struct.pack('!HH', 1, 1)
    opt = struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, 0)
    return struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + question + opt


def native_peer_query(spec, ident):
    original = query(spec, ident)
    return original[:-6] + b'\0\0\x80\0' + original[-2:]


def peer_reply(request, spec, address, ttl):
    ident = struct.unpack_from('!H', request)[0]
    require(request == native_peer_query(spec, ident),
            'native peer query differs from pinned input except DNSSEC OK')
    question = request[12:-11]
    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, ttl, 4)
    answer += ipaddress.IPv4Address(address).packed
    reply = (struct.pack('!6H', ident, 0x8180, 1, 1, 0, 1)
             + question + answer + query(spec, ident)[-11:])
    answers, authorities, additionals = record_sections(reply)
    require(len(answers) == 1 and not authorities and len(additionals) == 1
            and answers[0].owner == spec['name'] and answers[0].kind == 1
            and answers[0].ttl == ttl
            and str(ipaddress.IPv4Address(answers[0].data)) == address
            and additionals[0].kind == 41 and additionals[0].data == b'',
            'controlled peer response differs')
    return reply


def require_isolated_namespace():
    parent = os.environ.get('TDNS_STALE_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'TTL-zero capture requires a distinct network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    routes6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({row['ifname'] for row in links} == {'lo'} and not routes and not routes6,
            'TTL-zero namespace has another interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


def source_commit():
    commit = os.environ.get('TDNS_STALE_SOURCE_COMMIT') or subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    digests = {name: sha(ROOT / name) for name in SOURCES}
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    committed = not dirty
    if committed:
        validate_sources(commit, digests)
    return commit, committed, digests


def validate_sources(commit, digests, *, require_current=True):
    require(len(commit) == 40 and bytes.fromhex(commit)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False, capture_output=True).returncode == 0
            and set(digests) == set(SOURCES),
            'TTL-zero source identity differs')
    for path, digest in digests.items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'TTL-zero source changed: {path}')


def inspect_client(exchange, spec, ident):
    actual = packets(exchange, ident, spec)
    wire = bytes.fromhex(exchange['response_hex'])
    require(struct.unpack_from('!H', wire, 2)[0] == 0x8180,
            'native client response flags differ')
    return actual


def inspect_peer(exchange, spec):
    raw_query = bytes.fromhex(exchange['query_hex'])
    ident = struct.unpack_from('!H', raw_query)[0]
    require(raw_query == native_peer_query(spec, ident),
            'native peer query differs from pinned input except DNSSEC OK')
    parser_view = {**exchange, 'query_hex': query(spec, ident).hex()}
    return inspect_client(parser_view, spec, None)


def capture(folder, spec):
    peer = channel()
    processes = []
    raw = {'exchanges': [], 'peer': []}
    reply_addresses = [spec['old_address'], spec['new_address'], spec['third_address']]
    reply_ttls = [spec['prime_ttl'], spec['refresh_ttl'], spec['next_ttl']]
    observed = []
    peer_typed = []
    before_next_peer = 0
    try:
        with daemon(peer, processes=processes,
                    client_ms=spec['client_timeout_ms'], worker_ms=spec['forwarder_timeout_ms'],
                    stale_secs=spec['stale_window'], stale_wait_ms=spec['refresh_wait_ms'],
                    stale_retry_secs=spec['expiry_reset_ttl']) as (client, _):
            with channel() as observer:
                marker = b's05-stale-zero-ttl'
                observer.sendto(marker, peer.getsockname())
                check, source = peer.recvfrom(128)
                require(check == marker and source == observer.getsockname(),
                        'TTL-zero peer observer positive control failed')
            for offset, phase in enumerate(('prime', 'first', 'next')):
                if offset == 1:
                    time.sleep(spec['prime_ttl'] + 0.1)
                if offset == 2:
                    require(not select.select([peer], [], [], 0.02)[0],
                            'unsolicited peer work before next client query')
                    before_next_peer = len(peer_typed)
                ident = spec['first_id'] + offset
                since = time.monotonic()
                client_query = send(client, spec['name'], ident)
                require(client_query == query(spec, ident),
                        f'{phase} client query differs from pinned input')
                peer_query, source = peer.recvfrom(4096)
                require(source[0] == '127.0.0.1' and 0 < source[1] <= 65535,
                        f'{phase} peer source differs')
                response = peer_reply(peer_query, spec, reply_addresses[offset], reply_ttls[offset])
                peer.sendto(response, source)
                peer_exchange = {'query_hex': peer_query.hex(), 'response_hex': response.hex()}
                peer_typed.append(inspect_peer(peer_exchange, spec))
                raw['peer'].append({'phase': phase, 'source_ip': source[0],
                                    'source_port': source[1], **peer_exchange})
                client_reply = client.recv(4096)
                elapsed_ms = round((time.monotonic() - since) * 1000)
                exchange = {'query_hex': client_query.hex(), 'response_hex': client_reply.hex()}
                observed.append(inspect_client(exchange, spec, ident))
                raw['exchanges'].append({'phase': phase, 'elapsed_ms': elapsed_ms, **exchange})
            quiet = select.select([peer], [], [], spec['quiet_window_ms'] / 1000)[0]
            if quiet:
                raw['quiet_peer_query_hex'] = peer.recvfrom(4096)[0].hex()
    finally:
        peer.close()
    require(len(processes) == 1, 'TTL-zero daemon process observer missing')
    (folder / 'raw.json').write_text(json.dumps(raw, indent=2) + '\n')
    return {'process_id': processes[0].pid, 'observer_control': True,
            'prime': observed[0], 'first': observed[1], 'next': observed[2],
            'peer': peer_typed, 'peer_requests': len(peer_typed),
            'next_peer_requests': len(peer_typed) - before_next_peer,
            'first_before_stale_wait': raw['exchanges'][1]['elapsed_ms'] < spec['refresh_wait_ms'],
            'quiet_peer_requests': int(bool(quiet)),
            'direct_cache_state_observed': False}


def expected_reply(spec, offset):
    address = (spec['old_address'], spec['new_address'], spec['third_address'])[offset]
    ttl = (spec['prime_ttl'], spec['refresh_ttl'], spec['next_ttl'])[offset]
    return {'id': spec['first_id'] + offset, 'rcode': 0,
            'records': [{'type': 1, 'ttl': ttl, 'address': address, 'serial': None}],
            'ede': []}


def validate_candidate(row, spec):
    require(row['observer_control'] is True and row['direct_cache_state_observed'] is False,
            'TTL-zero observer status differs')
    for offset, phase in enumerate(('prime', 'first', 'next')):
        require(row[phase] == expected_reply(spec, offset),
                f'TTL-zero native {phase} reply differs')
        require(row['peer'][offset] == {key: value for key, value
                                        in expected_reply(spec, offset).items() if key != 'id'},
                f'TTL-zero {phase} peer reply differs')
    require(row['peer_requests'] == 3 and row['next_peer_requests'] == 1
            and row['first_before_stale_wait'] is True
            and row['quiet_peer_requests'] == 0,
            'TTL-zero next peer work or timing differs')


def negative_controls(row, spec):
    def reject(label, reason, change):
        changed = copy.deepcopy(row)
        change(changed)
        try:
            validate_candidate(changed, spec)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'TTL-zero negative control accepted: {label}')
    reject(CONTROLS[0], 'first reply differs',
           lambda row: row['first']['records'][0].update(ttl=30))
    reject(CONTROLS[1], 'next reply differs',
           lambda row: row['next']['records'][0].update(address='192.0.2.1'))
    reject(CONTROLS[2], 'next peer work',
           lambda row: row.update(next_peer_requests=0))
    reject(CONTROLS[3], 'first peer reply differs',
           lambda row: row['peer'][1]['records'][0].update(ttl=30))


def comparison(row, reference):
    trial = reference['trial']
    return {'first_answer': {'original': trial['first'], 'rust': row['first']},
            'next_answer': {'original': trial['next'], 'rust': row['next']},
            'peer_requests': {'original': reference['comparison']['peer_requests'],
                              'rust': row['peer_requests']},
            'next_peer_requests': {'original': trial['next_peer_queries'],
                                   'rust': row['next_peer_requests']},
            'retained_state_after_refresh': {'original': trial['stale_after_refresh'],
                                             'rust': 'not observed by daemon probe'}}


def validate_report(report, *, require_current=True):
    spec, reference = original()
    provenance = report['provenance']
    require(report['case'] == 'S05-CACHE-ADMISSION-002'
            and report['path'] == '--resolver-config/udp'
            and provenance['source_committed'] is True
            and provenance['input_sha256'] == sha(INPUT)
            and provenance['original_reference_sha256'] == sha(ORIGINAL)
            and provenance['rustc_version'].startswith('rustc 1.99.1 ')
            and len(provenance['daemon_executable_sha256']) == 64
            and bytes.fromhex(provenance['daemon_executable_sha256']),
            'TTL-zero report provenance differs')
    validate_sources(provenance['source_commit'], provenance['source_sha256'],
                     require_current=require_current)
    require(type(report['process_id']) is int and report['process_id'] > 0,
            'TTL-zero process observer missing')
    validate_candidate(report['result'], spec)
    negative_controls(report['result'], spec)
    altered = copy.deepcopy(provenance['source_sha256'])
    altered[SOURCES[0]] = '0' * 64
    try:
        validate_sources(provenance['source_commit'], altered,
                         require_current=require_current)
    except ValueError as error:
        require('source changed' in str(error),
                f'{CONTROLS[4]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'TTL-zero negative control accepted: {CONTROLS[4]}')
    require(report['reference_comparison'] == comparison(report['result'], reference)
            and report['controls_rejected'] == list(CONTROLS),
            'TTL-zero reference comparison or controls differ')


def compare_independent(first_path, second_path, *, require_current=True):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate_report(first, require_current=require_current)
    validate_report(second, require_current=require_current)
    compare_pair(first, second)
    reused = copy.deepcopy(second)
    reused['process_id'] = first['process_id']
    try:
        compare_pair(first, reused)
    except ValueError as error:
        require('daemon process reused' in str(error),
                f'{CONTROLS[-1]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'TTL-zero negative control accepted: {CONTROLS[-1]}')
    return {'case': first['case'], 'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'first_report': str(first_path), 'first_sha256': sha(first_path),
            'second_report': str(second_path), 'second_sha256': sha(second_path),
            'process_ids': [first['process_id'], second['process_id']],
            'controls_rejected': list(CONTROLS)}


def compare_pair(first, second):
    require(first['process_id'] != second['process_id'], 'TTL-zero daemon process reused')
    require({key: value for key, value in first.items() if key != 'process_id'}
            == {key: value for key, value in second.items() if key != 'process_id'},
            'TTL-zero independent normalized observations differ')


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
        require(committed, 'TTL-zero replay source is uncommitted')
        print(commit)
        return
    if args.report:
        require(not args.daemon and not args.compare,
                'offline validation does not start a daemon')
        validate_report(json.loads(args.report.read_bytes()))
        print('Committed native TTL-zero candidate evidence verified offline.')
        return
    if args.compare:
        require(not args.daemon, 'independent comparison does not start a daemon')
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    require(args.daemon is not None and Path.cwd().resolve() == ROOT,
            'capture requires tdnsd and the repository root')
    require_isolated_namespace()
    spec, reference = original()
    daemon_path = (ROOT / args.daemon).resolve()
    require(daemon_path.is_file(), 'tdnsd executable missing')
    run_root = ROOT / '.reference/native-stale-zero-ttl-runs'
    run_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=run_root))
    try:
        row = capture(folder, spec)
        commit, committed, digests = source_commit()
        report = {'case': spec['scenarios'][0]['case'], 'path': '--resolver-config/udp',
                  'provenance': {'source_commit': commit, 'source_committed': committed,
                                 'source_sha256': digests,
                                 'daemon_executable_sha256': sha(daemon_path),
                                 'rustc_version': subprocess.check_output(
                                     ['rustc', '+1.99.1', '--version'], text=True).strip(),
                                 'input_sha256': sha(INPUT),
                                 'original_reference_sha256': sha(ORIGINAL)},
                  'process_id': row.pop('process_id'), 'result': row,
                  'reference_comparison': comparison(row, reference),
                  'controls_rejected': list(CONTROLS)}
        (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
        validate_candidate(row, spec)
        negative_controls(row, spec)
        if committed:
            validate_report(report)
        else:
            print('provisional native TTL-zero report: source is uncommitted',
                  file=sys.stderr)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
