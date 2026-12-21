#!/usr/bin/env python3
"""Replay pinned S05-ECS-001 CNAME terminal denials on the native Rust daemon."""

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
from compare_resolver_cname_negative import validate_report as validate_original
from compare_resolver_ecs_wire import ecs_option, question_wire
from policy_report_wire import read_name, record_sections
from replay_native_ecs_private import parse_ecs_option
from replay_resolver_service import daemon, target


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-cname-negative-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-cname-negative-reference.json'
PEER = ('127.0.0.11', 53011)
SOURCES = (
    'tools/reference/capture_native_cname_negative.sh',
    'tools/reference/replay_native_cname_negative.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/replay_native_ecs_private.py',
    'tools/reference/compare_resolver_cname_negative.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-cname-negative-inputs.json',
    'evidence/s05/resolver-cname-negative-reference.json',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/udp.rs',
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
SINGLE_CONTROLS = (
    'client CNAME removed', 'client ECS scope changed',
    'warm peer work introduced', 'terminal peer query changed',
    'peer observer missing',
)
PAIR_CONTROLS = ('daemon executable digest changed', 'daemon process reused')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture():
    inputs = json.loads(INPUT.read_bytes())
    original = json.loads(ORIGINAL.read_bytes())
    validate_original(original, INPUT)
    require(inputs['case'] == 'S05-ECS-001'
            and inputs['scenario'] == 'cname_terminal_negative'
            and inputs['modes'] == ['nxdomain', 'nodata'],
            'native CNAME-negative fixture identity changed')
    return inputs, original


def isolated_namespace():
    parent = os.environ.get('TDNS_CNAME_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'native CNAME replay requires a distinct network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    routes6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({link['ifname'] for link in links} == {'lo'} and not routes and not routes6,
            'native CNAME replay namespace has another interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


def query(inputs, ident):
    ecs = ecs_option(ipaddress.ip_address(inputs['client_ecs']['address']),
                     inputs['client_ecs']['source'], 0)
    return (struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1)
            + question_wire(inputs['name'])
            + struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, len(ecs)) + ecs)


def peer_reply(request, inputs, mode):
    ident, flags, questions, answers, authorities, additionals = struct.unpack_from('!6H', request)
    name, end = read_name(request, 12)
    require((flags, questions, answers, authorities, additionals) == (0x0100, 1, 0, 0, 1)
            and name in (inputs['name'], inputs['target'])
            and request[end + 2:end + 4] == b'\0\1',
            'native CNAME peer query differs')
    qtype = struct.unpack_from('!H', request, end)[0]
    require((name, qtype) in ((inputs['name'], 1), (inputs['target'], 1),
                             (inputs['name'], 5)),
            'native CNAME peer QNAME or QTYPE differs')
    opt = record_sections(request)[2]
    require(len(opt) == 1 and opt[0].kind == 41
            and opt[0].dns_class == inputs['udp_limit'],
            'native CNAME peer OPT changed')
    sent = parse_ecs_option(opt[0].data)
    require(sent == {'family': 1, 'source': 24, 'scope': 0,
                     'address': '198.51.100.0'},
            'native CNAME peer ECS source changed')
    is_alias = name == inputs['name']
    scope = inputs['alias_scope'] if is_alias else inputs['denial_scope']
    ecs = ecs_option(ipaddress.ip_address(sent['address']), sent['source'], scope)
    question = request[12:end + 4]
    answer = authority = b''
    if is_alias:
        target_name = question_wire(inputs['target'])[:-4]
        answer = (b'\xc0\x0c' + struct.pack('!HHIH', 5, 1, inputs['ttl'], len(target_name))
                  + target_name)
    else:
        zone_name = question_wire(inputs['zone'])[:-4]
        primary = question_wire('ns.' + inputs['zone'])[:-4]
        responsible = question_wire('hostmaster.' + inputs['zone'])[:-4]
        body = primary + responsible + struct.pack('!5I', 1, 60, 60, 600, inputs['soa_minimum'])
        authority = (zone_name + struct.pack('!HHIH', 6, 1, inputs['ttl'], len(body)) + body)
    rcode = 3 if mode == 'nxdomain' and not is_alias else 0
    response = (struct.pack('!6H', ident, 0x8180 | rcode, 1, int(is_alias),
                            int(not is_alias), 1)
                + question + answer + authority
                + struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, len(ecs)) + ecs)
    return response, {'name': name, 'type': qtype, 'scope': scope,
                      'query_ecs': sent, 'response_ecs': parse_ecs_option(ecs)}


def inspect_reply(wire, inputs, ident):
    observed_id, flags, questions, answer_count, authority_count, additional_count = struct.unpack_from('!6H', wire)
    name, end = read_name(wire, 12)
    require(observed_id == ident and name == inputs['name']
            and wire[end:end + 4] == b'\0\1\0\1'
            and questions == 1 and additional_count == 1,
            'native CNAME client reply ID or question differs')
    answers, authorities, additionals = record_sections(wire)
    cname = []
    for record in answers:
        if record.kind == 5:
            destination, consumed = read_name(wire, record.offset)
            require(consumed == record.offset + len(record.data),
                    'native CNAME reply target layout differs')
            cname.append({'owner': record.owner, 'target': destination,
                          'ttl': record.ttl})
    soa = []
    for record in authorities:
        if record.kind == 6:
            primary, offset = read_name(wire, record.offset)
            responsible, offset = read_name(wire, offset)
            require(offset + 20 == record.offset + len(record.data),
                    'native CNAME reply SOA layout differs')
            values = struct.unpack_from('!5I', wire, offset)
            soa.append({'owner': record.owner, 'ttl': record.ttl,
                        'primary': primary, 'responsible': responsible,
                        'serial': values[0], 'minimum': values[4]})
    require(len(additionals) == 1 and additionals[0].kind == 41,
            'native CNAME client OPT differs')
    return {'rcode': flags & 0xf, 'flags': flags, 'cname': cname, 'soa': soa,
            'ecs': parse_ecs_option(additionals[0].data),
            'answer_count': answer_count, 'authority_count': authority_count}


def exchange(client, peer, packet, inputs, mode, ident, trace):
    client.send(packet)
    trace('client_query', packet)
    peers = []
    deadline = time.monotonic() + 5
    while True:
        remaining = deadline - time.monotonic()
        require(remaining > 0, 'native CNAME client timed out')
        ready, _, _ = select.select([peer, client], [], [], remaining)
        require(ready, 'native CNAME client or peer timed out')
        if peer in ready:
            request, source = peer.recvfrom(4096)
            trace('peer_query', request)
            require(len(peers) < 12 and source[0] == '127.0.0.1',
                    'native CNAME peer work unbounded or non-loopback')
            response, observation = peer_reply(request, inputs, mode)
            trace('peer_response', response)
            peer.sendto(response, source)
            peers.append(observation)
        if client in ready:
            reply = client.recv(4096)
            trace('client_reply', reply)
            return inspect_reply(reply, inputs, ident), peers, reply.hex()


def capture_mode(inputs, mode, folder):
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.bind(PEER)
    trace_path = folder / f'{mode}.jsonl'
    def trace(event, wire):
        with trace_path.open('a') as output:
            output.write(json.dumps({'event': event, 'wire_hex': wire.hex()}) + '\n')
    processes = []
    route = target(peer, '127.0.0.1')
    route['ecs'] = True
    try:
        with daemon(peer, views=[{'clients': '0.0.0.0/0', 'default': route}],
                    processes=processes, max_ecs_v4=24, max_ecs_v6=56) as (_, listener):
            marker = b's5c'
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
                control.bind(('127.0.0.1', 0))
                control.sendto(marker, PEER)
                received, source = peer.recvfrom(32)
                require(received == marker and source == control.getsockname(),
                        'native CNAME peer observer control failed')
            exchanges = []
            for index, source in enumerate(inputs['client_sources']):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.bind((source, 0))
                    client.connect(listener)
                    ident = inputs['first_id'] + inputs['modes'].index(mode) * 10 + index
                    request = query(inputs, ident)
                    result, peers, reply_hex = exchange(client, peer, request, inputs,
                                                       mode, ident, trace)
                    exchanges.append({'source': source, 'request_hex': request.hex(),
                                      'response_hex': reply_hex, 'reply': result,
                                      'peer_requests': len(peers), 'peers': peers})
            ready, _, _ = select.select([peer], [], [], inputs['quiet_ms'] / 1000)
            late = bool(ready)
            if late:
                trace('late_peer_query', peer.recvfrom(4096)[0])
    finally:
        peer.close()
    require(len(processes) == 1, 'native CNAME daemon process observer missing')
    return {
        'mode': mode, 'client_sources': [row['source'] for row in exchanges],
        'client_rcodes': [row['reply']['rcode'] for row in exchanges],
        'client_cname': [row['reply']['cname'] for row in exchanges],
        'client_soa': [row['reply']['soa'] for row in exchanges],
        'client_ecs': [row['reply']['ecs'] for row in exchanges],
        'client_flags': [row['reply']['flags'] for row in exchanges],
        'peer_requests': [row['peer_requests'] for row in exchanges],
        'peer_queries': [[row['name'], row['type']] for exchange in exchanges
                         for row in exchange['peers']],
        'peer_scopes': [row['scope'] for exchange in exchanges for row in exchange['peers']],
        'late_peer_request': late, 'peer_observer_control': True,
        'cache_record_observed': False,
    }, {'process': processes[0].pid, 'exchanges': exchanges}


def compare_to_original(results, original):
    comparisons = []
    for candidate, reference in zip(results, original['results'], strict=True):
        differences = {}
        fields = {
            'client_rcode': (candidate['client_rcodes'], [reference['client_rcode']] * 2),
            'client_cname': ([entry[0]['target'] if entry else None for entry in candidate['client_cname']],
                             [reference['client_cname']] * 2),
            'client_cname_ttls': ([entry[0]['ttl'] if entry else None for entry in candidate['client_cname']],
                                   reference['client_cname_ttls']),
            'client_soa': ([entry[0]['owner'] if entry else None for entry in candidate['client_soa']],
                           [reference['client_soa']] * 2),
            'client_soa_ttls': ([entry[0]['ttl'] if entry else None for entry in candidate['client_soa']],
                                 reference['client_soa_ttls']),
            'client_ecs_source': ([entry['source'] if entry else None for entry in candidate['client_ecs']],
                                  [reference['client_ecs_source']] * 2),
            'client_ecs_scope': ([entry['scope'] if entry else None for entry in candidate['client_ecs']],
                                 [reference['client_ecs_scope']] * 2),
            'peer_queries': (candidate['peer_queries'],
                             [[name, 1] for name, _ in reference['peer_queries']]),
            'peer_scopes': (candidate['peer_scopes'], reference['peer_scopes']),
            'peer_requests': (candidate['peer_requests'], reference['peer_requests']),
        }
        for field, (observed, expected) in fields.items():
            if observed != expected:
                differences[field] = {'original': expected, 'rust': observed}
        comparisons.append({'mode': candidate['mode'], 'differences': differences,
                            'rust_cache_metadata': 'not observed'})
    return comparisons


def validate_candidate(results, inputs):
    require([row['mode'] for row in results] == inputs['modes'],
            'native CNAME candidate mode set changed')
    for row in results:
        code = 3 if row['mode'] == 'nxdomain' else 0
        require(row['client_sources'] == inputs['client_sources']
                and row['client_rcodes'] == [code, code]
                and row['client_flags'] == [0x8180 | code] * 2,
                'native CNAME client status changed')
        require(len(row['client_cname']) == 2
                and all(len(aliases) == 1
                        and aliases[0]['owner'] == inputs['name']
                        and aliases[0]['target'] == inputs['target']
                        and 0 < aliases[0]['ttl'] <= inputs['ttl']
                        for aliases in row['client_cname']),
                'native CNAME client alias changed')
        require(len(row['client_soa']) == 2
                and all(len(records) == 1
                        and records[0]['owner'] == inputs['zone']
                        and records[0]['primary'] == 'ns.' + inputs['zone']
                        and records[0]['responsible'] == 'hostmaster.' + inputs['zone']
                        and records[0]['serial'] == 1
                        and records[0]['minimum'] == inputs['soa_minimum']
                        and 0 < records[0]['ttl'] <= inputs['ttl']
                        for records in row['client_soa']),
                'native CNAME client SOA changed')
        require(row['client_ecs'] == [{
            'family': 1, 'source': 24, 'scope': 24, 'address': '198.51.100.0'}] * 2,
            'native CNAME client ECS scope changed')
        require(row['peer_queries'] == [[inputs['name'], 1], [inputs['target'], 1],
                                        [inputs['name'], 5]]
                and row['peer_scopes'] == [16, 24, 16]
                and row['peer_requests'] == [3, 0]
                and row['late_peer_request'] is False,
                'native CNAME peer sequence or warm work changed')
        require(row['peer_observer_control'] is True
                and row['cache_record_observed'] is False,
                'native CNAME observer status changed')


def negative_controls(results, inputs):
    def reject(label, reason, change):
        altered = copy.deepcopy(results)
        change(altered)
        try:
            validate_candidate(altered, inputs)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'native CNAME negative control accepted: {label}')

    reject(SINGLE_CONTROLS[0], 'client alias', lambda rows: rows[0]['client_cname'].__setitem__(0, []))
    reject(SINGLE_CONTROLS[1], 'client ECS scope', lambda rows: rows[0]['client_ecs'][1].__setitem__('scope', 16))
    reject(SINGLE_CONTROLS[2], 'peer sequence or warm work', lambda rows: rows[0]['peer_requests'].__setitem__(1, 1))
    reject(SINGLE_CONTROLS[3], 'peer sequence or warm work', lambda rows: rows[0]['peer_queries'][1].__setitem__(1, 28))
    reject(SINGLE_CONTROLS[4], 'observer status', lambda rows: rows[0].__setitem__('peer_observer_control', False))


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
                    f'native CNAME source not committed: {path}')
    return {'source_commit': commit, 'source_committed': committed,
            'source_sha256': digests, 'daemon_executable_sha256': sha(daemon_path),
            'rustc_version': subprocess.check_output(['rustc', '+1.99.1', '--version'],
                                                     text=True).strip(),
            'input_sha256': sha(INPUT), 'original_reference_sha256': sha(ORIGINAL)}


def validate_report(report, *, require_current=True):
    inputs, original = fixture()
    build = report['provenance']
    commit = build['source_commit']
    require(report['case'] == inputs['case']
            and report['path'] == '--resolver-config/udp'
            and build['source_committed'] is True
            and build['input_sha256'] == sha(INPUT)
            and build['original_reference_sha256'] == sha(ORIGINAL)
            and build['rustc_version'].startswith('rustc 1.99.1 ')
            and len(commit) == 40 and bytes.fromhex(commit)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False, capture_output=True).returncode == 0
            and len(build['daemon_executable_sha256']) == 64
            and bytes.fromhex(build['daemon_executable_sha256'])
            and (set(build['source_sha256']) == set(SOURCES) if require_current else
                 set(build['source_sha256']) in (
                     set(SOURCES), set(SOURCES) - {'crates/tdns-resolver/src/backend/udp.rs'})),
            'native CNAME candidate identity or source provenance changed')
    for path, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'native CNAME candidate source changed: {path}')
    require(len(report['process_ids']) == len(set(report['process_ids'])) == 2
            and len(report['results']) == 2,
            'native CNAME daemon process or mode count differs')
    validate_candidate(report['results'], inputs)
    negative_controls(report['results'], inputs)
    require(report['reference_comparison'] == compare_to_original(report['results'], original)
            and report['controls_rejected'] == list(SINGLE_CONTROLS),
            'native CNAME comparison or controls changed')


def check_sources():
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'native CNAME replay sources have uncommitted changes')
    for path in SOURCES:
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == sha(ROOT / path),
                f'native CNAME replay source not committed: {path}')
    return commit


def compare_report_identity(first, second):
    ids = first['process_ids'] + second['process_ids']
    require(len(ids) == len(set(ids)) == 4,
            'native CNAME independent process IDs reused')
    one = {key: value for key, value in first.items() if key != 'process_ids'}
    two = {key: value for key, value in second.items() if key != 'process_ids'}
    require(one == two, 'native CNAME independent normalized observations differ')
    return ids


def paired_negative_controls(first, second):
    altered = copy.deepcopy(second)
    digest = altered['provenance']['daemon_executable_sha256']
    altered['provenance']['daemon_executable_sha256'] = ('0' if digest[0] != '0' else '1') + digest[1:]
    try:
        compare_report_identity(first, altered)
    except ValueError as error:
        require('normalized observations differ' in str(error),
                f'{PAIR_CONTROLS[0]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'native CNAME negative control accepted: {PAIR_CONTROLS[0]}')
    altered = copy.deepcopy(second)
    altered['process_ids'][0] = first['process_ids'][0]
    try:
        compare_report_identity(first, altered)
    except ValueError as error:
        require('process IDs reused' in str(error),
                f'{PAIR_CONTROLS[1]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'native CNAME negative control accepted: {PAIR_CONTROLS[1]}')


def compare_independent(first_path, second_path, *, require_current=True):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate_report(first, require_current=require_current)
    validate_report(second, require_current=require_current)
    ids = compare_report_identity(first, second)
    paired_negative_controls(first, second)
    return {'case': first['case'], 'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'first_report': str(first_path), 'first_sha256': sha(first_path),
            'second_report': str(second_path), 'second_sha256': sha(second_path),
            'process_ids': ids,
            'controls_rejected': first['controls_rejected'] + list(PAIR_CONTROLS)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', nargs='?', help='tdnsd executable for isolated capture')
    parser.add_argument('--report', type=Path, help='validate a committed normalized report offline')
    parser.add_argument('--compare', nargs=2, type=Path, metavar=('FIRST', 'SECOND'))
    parser.add_argument('--check-sources', action='store_true')
    args = parser.parse_args()
    if args.check_sources:
        require(args.daemon is None and args.report is None and args.compare is None,
                'source check does not start a capture')
        print(check_sources())
        return
    if args.compare is not None:
        require(args.daemon is None and args.report is None,
                'independent comparison does not start capture')
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    if args.report is not None:
        require(args.daemon is None, 'offline report validation does not start daemon')
        validate_report(json.loads(args.report.read_bytes()))
        print('Committed native CNAME candidate evidence verified offline.')
        return
    require(args.daemon is not None and Path.cwd().resolve() == ROOT,
            'native CNAME capture requires daemon and repository root')
    isolated_namespace()
    daemon_path = (ROOT / args.daemon).resolve()
    require(daemon_path.is_file(), 'native CNAME daemon executable missing')
    inputs, original = fixture()
    run_root = ROOT / '.reference/native-cname-negative-runs'
    run_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=run_root))
    try:
        observations = [capture_mode(inputs, mode, folder)
                        for mode in inputs['modes']]
        results, raw = zip(*observations, strict=True)
        process_ids = [entry['process'] for entry in raw]
        require(len(set(process_ids)) == 2, 'native CNAME daemon process reused')
        (folder / 'raw.json').write_text(json.dumps(raw, indent=2) + '\n')
        comparison = {'case': inputs['case'], 'path': '--resolver-config/udp',
                      'provenance': provenance(daemon_path),
                      'process_ids': process_ids, 'results': results,
                      'reference_comparison': compare_to_original(results, original),
                      'controls_rejected': []}
        (folder / 'comparison.json').write_text(json.dumps(comparison, indent=2) + '\n')
        validate_candidate(results, inputs)
        negative_controls(results, inputs)
        comparison['controls_rejected'] = list(SINGLE_CONTROLS)
        (folder / 'comparison.json').write_text(json.dumps(comparison, indent=2) + '\n')
        if comparison['provenance']['source_committed']:
            validate_report(comparison)
        else:
            print('provisional native CNAME report: replay source uncommitted', file=sys.stderr)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
