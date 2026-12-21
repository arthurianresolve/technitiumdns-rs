#!/usr/bin/env python3
"""Replay S05-STALE-002 against the Rust daemon with the frozen original input.

Capture runs only inside a fresh, loopback-only network namespace. Raw DNS
packets and process details stay under ignored .reference/; the committed
report contains typed observations and separately identified differences.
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
from compare_resolver_stale_referral import validate_reference, wire_packets
from policy_report_wire import read_name, record_sections, report_text
from replay_resolver_service import channel, daemon, send


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-stale-referral-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-stale-referral-reference.json'
SOURCES = (
    'tools/reference/capture_native_stale_referral.sh',
    'tools/reference/replay_native_stale_referral.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_stale_referral.py',
    'tools/reference/compare_resolver_sharing.py',
    'tools/reference/compare_resolver_stale.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-stale-referral-inputs.json',
    'evidence/s05/resolver-stale-referral-reference.json',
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
    'stale first answer removed',
    'warm stale answer changed',
    'referral peer target changed',
    'post-first peer work introduced',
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


def source_commit():
    commit = os.environ.get('TDNS_STALE_REFERRAL_SOURCE_COMMIT') or subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    digests = {name: sha(ROOT / name) for name in SOURCES}
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    committed = not dirty
    if committed:
        for path, digest in digests.items():
            blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                                  capture_output=True, check=False)
            require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest,
                    f'uncommitted native stale-referral source: {path}')
    return commit, committed, digests


def require_isolated_namespace():
    parent = os.environ.get('TDNS_STALE_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'native stale-referral capture requires a distinct network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    routes6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({row['ifname'] for row in links} == {'lo'} and not routes and not routes6,
            'native stale-referral namespace has another interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


def inspect_client(exchange, spec, ident):
    query = bytes.fromhex(exchange['query_hex'])
    wire = bytes.fromhex(exchange['response_hex'])
    packets = wire_packets(spec)
    require(query == packets['query'](ident), 'client query differs from pinned input')
    require(len(wire) >= 12, 'truncated client reply')
    reply_id, flags, questions, answer_count, authority_count, additional_count = struct.unpack_from('!6H', wire)
    name, end = read_name(wire, 12)
    require(reply_id == ident and name == spec['name']
            and wire[end:end + 4] == b'\0\1\0\1' and questions == 1,
            'client reply identity differs')
    answers, authorities, additionals = record_sections(wire)
    require((answer_count, authority_count, additional_count)
            == (len(answers), len(authorities), len(additionals))
            and len(additionals) == 1 and additionals[0].kind == 41
            and additionals[0].owner == ''
            and additionals[0].dns_class == spec['udp_limit'],
            'client DNS sections or OPT differ')
    _txt, ede = report_text((), [(entry.kind, entry.ttl, entry.data) for entry in additionals])
    address = None
    ttl = None
    if answers:
        require(len(answers) == 1 and answers[0].owner == spec['name']
                and answers[0].kind == 1 and answers[0].dns_class == 1
                and len(answers[0].data) == 4,
                'client answer differs from controlled A shape')
        address = str(ipaddress.IPv4Address(answers[0].data))
        ttl = answers[0].ttl
    return {'id': reply_id, 'rcode': flags & 0xF, 'flags': flags,
            'answer_count': answer_count, 'authority_count': authority_count,
            'address': address, 'ttl': ttl, 'ede': ede}


def receive(client, query, spec, ident, since):
    wire = client.recv(4096)
    elapsed = round((time.monotonic() - since) * 1000)
    exchange = {'query_hex': query.hex(), 'response_hex': wire.hex()}
    return inspect_client(exchange, spec, ident), exchange, elapsed


def native_peer_query(spec, ident):
    original_query = wire_packets(spec)['query'](ident)
    return original_query[:-6] + b'\0\0\x80\0' + original_query[-2:]


def receive_peer(peer, spec):
    wire, source = peer.recvfrom(4096)
    require(source[0] == '127.0.0.1' and 0 < source[1] <= 65535,
            'native peer source differs')
    ident = struct.unpack_from('!H', wire)[0]
    require(wire == native_peer_query(spec, ident),
            'native peer query differs from pinned input except DNSSEC OK')
    return wire, source


def release_original_peer(peer, request, spec, phase):
    query, source = request
    ident = struct.unpack_from('!H', query)[0]
    packet = wire_packets(spec)['prime' if phase == 'prime' else 'referral'](ident)
    answers, authorities, additionals = record_sections(packet)
    require(len(additionals) == 1 and additionals[0].kind == 41,
            'controlled peer response OPT differs')
    if phase == 'prime':
        require(len(answers) == 1 and not authorities
                and answers[0].kind == 1 and answers[0].ttl == spec['prime_ttl']
                and str(ipaddress.IPv4Address(answers[0].data)) == spec['old_address'],
                'controlled prime peer response differs')
        typed = {'rcode': 0, 'answer_count': 1, 'address': spec['old_address'],
                 'ttl': answers[0].ttl}
    else:
        require(not answers and len(authorities) == 1
                and authorities[0].owner == spec['zone']
                and authorities[0].kind == 2 and authorities[0].dns_class == 1,
                'controlled referral peer response differs')
        nameserver, end = read_name(packet, authorities[0].offset)
        require(end == authorities[0].offset + len(authorities[0].data),
                'controlled referral NS RDATA differs')
        typed = {'rcode': 0, 'answer_count': 0,
                 'authority_ns': nameserver, 'ttl': authorities[0].ttl}
    peer.sendto(packet, source)
    raw = {'phase': phase, 'query_id': ident, 'query_hex': query.hex(),
           'response_hex': packet.hex(), 'source_ip': source[0],
           'source_port': source[1]}
    return raw, typed


def capture(folder, spec):
    packets = wire_packets(spec)
    peer = channel()
    processes = []
    raw = {'exchanges': [], 'peer': []}
    try:
        with daemon(peer, processes=processes,
                    client_ms=spec['client_timeout_ms'], worker_ms=spec['forwarder_timeout_ms'],
                    stale_secs=spec['stale_window'], stale_wait_ms=spec['refresh_wait_ms'],
                    stale_retry_secs=spec['expiry_reset_ttl']) as (client, _):
            with channel() as observer:
                marker = b's05-stale-referral'
                observer.sendto(marker, peer.getsockname())
                observed, source = peer.recvfrom(128)
                require(observed == marker and source == observer.getsockname(),
                        'peer observer positive control failed')
            ident = spec['first_id']
            prime_start = time.monotonic()
            prime_query = send(client, spec['name'], ident)
            require(prime_query == packets['query'](ident), 'prime input differs')
            request = receive_peer(peer, spec)
            peer_raw, _prime_typed = release_original_peer(peer, request, spec, 'prime')
            raw['peer'].append(peer_raw)
            prime, exchange, _ = receive(client, prime_query, spec, ident, prime_start)
            raw['exchanges'].append({'phase': 'prime', **exchange})
            time.sleep(spec['prime_ttl'] + 0.1)

            ident += 1
            first_start = time.monotonic()
            first_query = send(client, spec['name'], ident)
            require(first_query == packets['query'](ident), 'refresh input differs')
            request = receive_peer(peer, spec)
            peer_raw, refresh_typed = release_original_peer(peer, request, spec, 'refresh')
            raw['peer'].append(peer_raw)
            first, exchange, first_ms = receive(client, first_query, spec, ident, first_start)
            raw['exchanges'].append({'phase': 'first', **exchange})
            after_first = select.select([peer], [], [], spec['post_first_window_ms'] / 1000)[0]
            post_first_packet = peer.recvfrom(4096)[0] if after_first else None
            if post_first_packet is not None:
                raw['post_first_peer_query_hex'] = post_first_packet.hex()

            ident += 1
            next_start = time.monotonic()
            next_query = send(client, spec['name'], ident)
            require(next_query == packets['query'](ident), 'next input differs')
            next_reply, exchange, next_ms = receive(client, next_query, spec, ident, next_start)
            raw['exchanges'].append({'phase': 'next', **exchange})
            quiet = select.select([peer], [], [], spec['quiet_window_ms'] / 1000)[0]
            quiet_packet = peer.recvfrom(4096)[0] if quiet else None
            if quiet_packet is not None:
                raw['quiet_peer_query_hex'] = quiet_packet.hex()
            raw['elapsed_ms'] = {'first': first_ms, 'next': next_ms}
    finally:
        peer.close()
    require(len(processes) == 1, 'daemon process observer missing')
    (folder / 'raw.json').write_text(json.dumps(raw, indent=2) + '\n')
    return {'process_id': processes[0].pid,
            'observer_control': True,
            'prime': prime, 'first': first, 'next': next_reply,
            'refresh_peer': refresh_typed,
            'first_before_stale_wait': first_ms < spec['refresh_wait_ms'],
            'next_before_stale_wait': next_ms < spec['refresh_wait_ms'],
            'peer_queries': len(raw['peer']),
            'peer_queries_after_first': int(post_first_packet is not None),
            'peer_queries_in_quiet_window': int(quiet_packet is not None),
            'direct_cache_state_observed': False}


def validate_candidate(row, spec):
    require(row['observer_control'] is True and row['direct_cache_state_observed'] is False,
            'native observer status differs')
    require(row['prime'] == {'id': spec['first_id'], 'rcode': 0, 'flags': 0x8180,
                             'answer_count': 1, 'authority_count': 0,
                             'address': spec['old_address'], 'ttl': spec['prime_ttl'], 'ede': []},
            'native prime answer differs')
    for phase, ident in (('first', spec['first_id'] + 1), ('next', spec['first_id'] + 2)):
        reply = row[phase]
        require(reply['id'] == ident and reply['rcode'] == 0 and reply['flags'] == 0x8180
                and reply['answer_count'] == 1 and reply['authority_count'] == 0
                and reply['address'] == spec['old_address']
                and type(reply['ttl']) is int and 1 <= reply['ttl'] <= spec['stale_answer_ttl']
                and reply['ede'] == [{'code': 3, 'text': spec['name'] + ' A IN'}],
                f'native {phase} stale answer differs')
    require(row['first_before_stale_wait'] is True and row['next_before_stale_wait'] is True,
            'native stale reply exceeded configured wait')
    require(row['refresh_peer'] == {'rcode': 0, 'answer_count': 0,
                                    'authority_ns': spec['name_server'],
                                    'ttl': spec['referral_ttl']},
            'native referral peer response differs')
    require(row['peer_queries'] == 2 and row['peer_queries_after_first'] == 0
            and row['peer_queries_in_quiet_window'] == 0,
            'native peer work differs')


def negative_controls(row, spec):
    def reject(label, reason, change):
        altered = copy.deepcopy(row)
        change(altered)
        try:
            validate_candidate(altered, spec)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'native stale-referral negative control accepted: {label}')

    reject(CONTROLS[0], 'first stale answer differs',
           lambda row: row['first'].update(answer_count=0, address=None, ttl=None, ede=[]))
    reject(CONTROLS[1], 'next stale answer differs',
           lambda row: row['next'].update(address='192.0.2.2'))
    reject(CONTROLS[2], 'referral peer response differs',
           lambda row: row['refresh_peer'].update(authority_ns='bad.lab.example.com'))
    reject(CONTROLS[3], 'peer work differs',
           lambda row: row.update(peer_queries_after_first=1))


def comparison(row, reference):
    trial = reference['trial']
    return {'first_answer': {'original': trial['first'], 'rust': row['first']},
            'next_answer': {'original': trial['next'], 'rust': row['next']},
            'peer_queries': {'original': trial['peer_queries'], 'rust': row['peer_queries']},
            'peer_queries_after_first': {'original': trial['peer_queries_after_first'],
                                         'rust': row['peer_queries_after_first']},
            'direct_cache_state': {'original': trial['after_first'],
                                   'rust': 'not observed by daemon probe'}}


def validate_provenance(provenance, *, require_current=True):
    commit = provenance['source_commit']
    require(provenance['source_committed'] is True
            and provenance['input_sha256'] == sha(INPUT)
            and provenance['original_reference_sha256'] == sha(ORIGINAL)
            and provenance['rustc_version'].startswith('rustc 1.99.1 ')
            and len(commit) == 40 and bytes.fromhex(commit)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False, capture_output=True).returncode == 0
            and len(provenance['daemon_executable_sha256']) == 64
            and bytes.fromhex(provenance['daemon_executable_sha256'])
            and set(provenance['source_sha256']) == set(SOURCES),
            'native stale-referral provenance differs')
    for path, digest in provenance['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'native stale-referral source changed: {path}')


def validate_report(report, *, require_current=True):
    spec, reference = original()
    require(report['case'] == spec['case'] and report['path'] == '--resolver-config/udp',
            'native stale-referral report case or path differs')
    validate_provenance(report['provenance'], require_current=require_current)
    require(type(report['process_id']) is int and report['process_id'] > 0,
            'native daemon process ID missing')
    validate_candidate(report['result'], spec)
    negative_controls(report['result'], spec)
    bad = copy.deepcopy(report)
    bad['provenance']['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        validate_provenance(bad['provenance'], require_current=require_current)
    except ValueError as error:
        require('source changed' in str(error),
                f'{CONTROLS[4]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'native stale-referral negative control accepted: {CONTROLS[4]}')
    require(report['reference_comparison'] == comparison(report['result'], reference)
            and report['controls_rejected'] == list(CONTROLS),
            'native stale-referral comparison or controls differ')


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
        require('process reused' in str(error),
                f'{CONTROLS[-1]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'native stale-referral negative control accepted: {CONTROLS[-1]}')
    return {'case': first['case'], 'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'first_report': str(first_path), 'first_sha256': sha(first_path),
            'second_report': str(second_path), 'second_sha256': sha(second_path),
            'process_ids': [first['process_id'], second['process_id']],
            'controls_rejected': first['controls_rejected']}


def compare_pair(first, second):
    require(first['process_id'] != second['process_id'], 'native stale-referral process reused')
    one = {key: value for key, value in first.items() if key != 'process_id'}
    two = {key: value for key, value in second.items() if key != 'process_id'}
    require(one == two, 'native stale-referral observations differ across processes')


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
        require(committed, 'native stale-referral replay source is uncommitted')
        print(commit)
        return
    if args.report:
        require(not args.daemon and not args.compare, 'report mode does not start a capture')
        validate_report(json.loads(args.report.read_bytes()))
        print('Committed native stale-referral candidate evidence verified offline.')
        return
    if args.compare:
        require(not args.daemon, 'independent comparison does not start a capture')
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    require(args.daemon is not None and Path.cwd().resolve() == ROOT,
            'run the capture from the repository root with tdnsd')
    require_isolated_namespace()
    spec, reference = original()
    daemon_path = (ROOT / args.daemon).resolve()
    require(daemon_path.is_file(), 'tdnsd executable missing')
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=ROOT / '.reference/native-stale-referral-runs'))
    try:
        row = capture(folder, spec)
        commit, committed, digests = source_commit()
        report = {'case': spec['case'], 'path': '--resolver-config/udp',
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
            print('provisional native stale-referral report: source is uncommitted',
                  file=sys.stderr)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
