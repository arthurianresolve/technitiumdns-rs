#!/usr/bin/env python3
"""Replay Q027's synthetic original packets through a loopback-only Rust daemon.

After a source-bound capture, use --export CAPTURE_DIR OUTPUT_DIR to publish
typed/hash evidence. Use --verify-export OUTPUT_DIR for offline verification.
"""

import argparse
import copy
from functools import lru_cache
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
from policy_report_wire import record_sections, read_name
from replay_resolver_service import daemon, target
from runtime_source import capture_runtime_source, validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-ecs-zero-denial-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-ecs-zero-denial-reference.json'
INPUT_SHA256 = '13d693cbee4cc93974ee7f34c7e6793d671cbd1eeedc2254f646f0d319049597'
ORIGINAL_SHA256 = 'faac083bacdb70e4ea74dd2e1704bbdd7dce52d24ecd86353e763f22de50e5ff'
PEER = ('127.0.0.11', 53011)
CASE = 'S05-STALE-ZERO-DENIAL'
CONTROLS = ('client answer changed', 'client denial RCODE changed',
            'client ECS scope changed', 'covered peer work changed',
            'disjoint peer work changed', 'observer disabled',
            'source digest changed', 'executable digest changed',
            'daemon process reused')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def digest(wire):
    return hashlib.sha256(wire).hexdigest()


def inputs_and_reference():
    require(sha(INPUT) == INPUT_SHA256 and sha(ORIGINAL) == ORIGINAL_SHA256,
            'native zero-denial reviewed original fixture digest differs')
    spec = json.loads(INPUT.read_bytes())
    reference = json.loads(ORIGINAL.read_bytes())
    require(spec['case'] == reference['case'] == CASE and
            reference['input_sha256'] == sha(INPUT) and
            reference['controls_rejected'] and
            len(spec['scenarios']) == len(reference['result']) ==
            len(reference['repeat']) == 2,
            'native zero-denial frozen original identity differs')
    return spec, reference


def client_query(spec, scenario, step, index):
    ident = spec['first_id'] + index
    name = question_wire(scenario['name'])
    option = ecs_option(ipaddress.IPv4Address(step['address']), step['source'], 0)
    return (struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + name +
            struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, len(option)) + option)


def peer_query(spec, scenario, step, ident=0, *, dnssec_ok=False):
    name = question_wire(scenario['name'])
    option = ecs_option(ipaddress.IPv4Address(step['address']),
                        spec['max_source'], 0)
    return (struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + name +
            struct.pack('!BHHIH', 0, 41, spec['udp_limit'],
                        0x8000 if dnssec_ok else 0, len(option)) + option)


def peer_reply(spec, scenario, step, ident=0):
    name = question_wire(scenario['name'])
    denial = step['peer_kind'] == 'denial'
    rcode = 3 if denial and scenario['kind'] == 'nxdomain' else 0
    answer = authority = b''
    if denial:
        zone_offset = 12 + 1 + len(scenario['name'].split('.')[0])
        require(zone_offset < 256 and scenario['zone'] == 'example',
                'zero-denial synthetic SOA zone differs')
        pointer = bytes((0xc0, zone_offset))
        rdata = (b'\x02ns' + pointer + b'\x0ahostmaster' + pointer +
                 struct.pack('!5I', 1, 60, 60, 600, 0))
        authority = (pointer + struct.pack('!HHIH', 6, 1, 0, len(rdata)) + rdata)
    else:
        answer = (b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, step['peer_ttl'], 4) +
                  ipaddress.IPv4Address(step['peer_answer']).packed)
    option = ecs_option(ipaddress.IPv4Address(step['address']), spec['max_source'],
                        step['peer_scope'])
    opt = struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, len(option)) + option
    return (struct.pack('!6H', ident, 0x8180 | rcode, 1, bool(answer),
                        bool(authority), 1) + name + answer + authority + opt)


def check_fixture(spec, reference):
    for pass_name in ('result', 'repeat'):
        for scenario_index, (scenario, trial) in enumerate(zip(
                spec['scenarios'], reference[pass_name], strict=True)):
            require(trial['scenario'] == scenario['kind'] and
                    trial['name'] == scenario['name'] and
                    trial['initial_entries'] == 0 and trial['initial_stored'] == [],
                    'native zero-denial original scenario differs')
            for step_index, (step, row) in enumerate(zip(
                    scenario['steps'], trial['rows'], strict=True)):
                index = scenario_index * len(scenario['steps']) + step_index
                query = client_query(spec, scenario, step, index)
                require(row['id'] == step['id'] and
                        digest(query) == row['client_query_sha256'],
                        'native zero-denial constructed client query hash differs')
                if row['peer'] is not None:
                    reply = peer_reply(spec, scenario, step)
                    outbound = peer_query(spec, scenario, step)
                    require(digest(reply) ==
                            row['peer']['normalized_response_sha256'] and
                            digest(outbound) ==
                            row['peer']['normalized_query_sha256'],
                            'native zero-denial constructed original peer packet hash differs')
    scenario = spec['scenarios'][0]
    broad, disjoint = scenario['steps'][:2]
    expected = peer_query(spec, scenario, broad, 0x1234, dnssec_ok=True)
    validate_outbound_query(expected, spec, scenario, broad)
    for changed in (peer_query(spec, scenario, broad, 0x1234),
                    peer_query(spec, scenario, disjoint, 0x1234, dnssec_ok=True)):
        try:
            validate_outbound_query(changed, spec, scenario, broad)
        except ValueError as error:
            require('current step fixture' in str(error),
                    f'native zero-denial outbound control rejected for wrong reason: {error}')
        else:
            raise ValueError('native zero-denial wrong-DO or wrong-prefix peer query accepted')
    return {'client_queries': sum(len(s['steps']) for s in spec['scenarios']),
            'peer_reply_hashes': sum(row['peer'] is not None
                                     for trial in reference['result']
                                     for row in trial['rows']),
            'input_sha256': sha(INPUT), 'original_reference_sha256': sha(ORIGINAL)}


def isolated():
    parent = os.environ.get('TDNS_ZERO_DENIAL_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[') and
            os.readlink('/proc/self/ns/net') != parent,
            'native zero-denial capture needs a separate network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    routes6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({row['ifname'] for row in links} == {'lo'} and not routes and not routes6,
            'native zero-denial namespace has another interface or route')
    if 'UP' in links[0]['flags']:
        return  # CI brought up loopback before dropping privileges.
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


SOURCE_ROOTS = ('crates', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', '.cargo')
SOURCE_HELPERS = {
    'tools/reference/replay_native_ecs_zero_denial.py',
    'tools/reference/capture_native_ecs_zero_denial.sh',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/compare_resolver_ecs.py',
    'tools/reference/policy_report_wire.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_sharing.py',
    'tools/reference/compare_resolver_stale.py',
    'evidence/s05/resolver-ecs-zero-denial-inputs.json',
    'evidence/s05/resolver-ecs-zero-denial-reference.json',
}


def source_paths(commit=None):
    command = (['git', 'ls-files', '--', *SOURCE_ROOTS] if commit is None else
               ['git', 'ls-tree', '-r', '--name-only', commit, '--', *SOURCE_ROOTS])
    tracked = subprocess.check_output(command, cwd=ROOT, text=True).splitlines()
    return tuple(sorted(set(tracked) | SOURCE_HELPERS))


def source_identity():
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT,
                                     text=True).strip()
    capture_runtime_source(ROOT, commit)
    paths = source_paths()
    digests = {name: sha(ROOT / name) for name in paths}
    dirty = subprocess.check_output(
        ['git', 'status', '--porcelain', '--untracked-files=all', '--', 'crates',
         *paths], cwd=ROOT, text=True).strip()
    return commit, not dirty, digests


@lru_cache(maxsize=8192)
def _committed_digest(root, commit, path):
    """Cache immutable blobs only; working-tree bytes are checked on every call."""
    blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=root,
                          capture_output=True, check=False)
    return digest(blob.stdout) if blob.returncode == 0 else None


def validate_sources(commit, digests, *, require_current=True):
    require(type(commit) is str and len(commit) == 40
            and all(character in '0123456789abcdef' for character in commit),
            'native zero-denial source identity differs')
    resolved = subprocess.run(['git', 'rev-parse', '--verify', f'{commit}^{{commit}}'],
                              cwd=ROOT, capture_output=True, check=False)
    require(resolved.returncode == 0 and resolved.stdout.strip() == commit.encode() and
            subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=ROOT, check=False, capture_output=True).returncode == 0 and
            set(digests) == set(source_paths() if require_current else source_paths(commit)),
            'native zero-denial source identity differs')
    if require_current:
        dirty = subprocess.check_output(['git', 'status', '--porcelain',
                                         '--untracked-files=all', '--', 'crates'],
                                        cwd=ROOT, text=True).strip()
        require(not dirty, 'native zero-denial crates tree is dirty or has untracked source')
    for path, expected in digests.items():
        committed = _committed_digest(ROOT, commit, path)
        require(committed is not None and committed == expected and
                (not require_current or sha(ROOT / path) == expected),
                f'native zero-denial source digest differs: {path}')


def parse_options(packet):
    additional = record_sections(packet)[2]
    if not additional:
        return {'ecs': None, 'ede': [], 'do': False, 'other': []}
    require(len(additional) == 1 and additional[0].kind == 41 and
            additional[0].owner == '',
            'native zero-denial unexpected additional records')
    opt = additional[0]
    data = opt.data
    ecs = None
    ede = []
    other = []
    pos = 0
    while pos < len(data):
        require(pos + 4 <= len(data), 'native zero-denial EDNS option truncated')
        code, length = struct.unpack_from('!HH', data, pos)
        value = data[pos + 4:pos + 4 + length]
        require(len(value) == length, 'native zero-denial EDNS data truncated')
        if code == 8:
            require(ecs is None and len(value) >= 4, 'native zero-denial ECS repeated or short')
            family, source, scope = struct.unpack_from('!HBB', value)
            require(family == 1 and source <= 32 and scope <= 32 and
                    len(value) == 4 + (source + 7) // 8,
                    'native zero-denial ECS malformed')
            address = str(ipaddress.IPv4Address(value[4:] + bytes(4 - len(value[4:]))))
            ecs = {'source': source, 'scope': scope, 'address': address}
        elif code == 15:
            require(len(value) >= 2, 'native zero-denial EDE malformed')
            ede.append({'code': int.from_bytes(value[:2], 'big'),
                        'text': value[2:].decode('utf-8')})
        else:
            other.append(code)
        pos += 4 + length
    return {'ecs': ecs, 'ede': ede, 'do': bool(opt.ttl & 0x8000), 'other': other}


def inspect_packet(packet, scenario, ident=None, *, response):
    require(len(packet) >= 12, 'native zero-denial DNS packet truncated')
    actual, flags, questions, answers, authority, additional = struct.unpack_from(
        '!6H', packet)
    question = question_wire(scenario['name'])
    require((ident is None or actual == ident) and
            questions == 1 and packet[12:12 + len(question)] == question and
            (bool(flags & 0x8000) == response),
            'native zero-denial DNS packet identity differs')
    records, negative, extras = record_sections(packet)
    require(len(records) == answers and len(negative) == authority and
            len(extras) == additional and len(records) <= 1 and
            len(negative) <= 1,
            'native zero-denial DNS record counts differ')
    address = ttl = None
    if records:
        record = records[0]
        require(record.owner == scenario['name'] and record.kind == 1 and
                record.dns_class == 1 and len(record.data) == 4,
                'native zero-denial unexpected answer RR')
        address = str(ipaddress.IPv4Address(record.data))
        ttl = record.ttl
    soa = None
    if negative:
        record = negative[0]
        require(record.owner == scenario['zone'] and record.kind == 6 and
                record.dns_class == 1,
                'native zero-denial unexpected authority RR')
        primary, first_end = read_name(packet, record.offset)
        responsible, second_end = read_name(packet, first_end)
        require(second_end + 20 == record.offset + len(record.data),
                'native zero-denial SOA length differs')
        serial, refresh, retry, expire, minimum = struct.unpack_from(
            '!5I', packet, second_end)
        soa = {'owner': record.owner, 'ttl': record.ttl, 'minimum': minimum,
               'primary': primary, 'responsible': responsible,
               'serial': serial, 'refresh': refresh, 'retry': retry, 'expire': expire}
    edns = parse_options(packet)
    return {'id': actual, 'flags': flags, 'rcode': flags & 0xf,
            'answer': address, 'answer_ttl': ttl, 'soa': soa,
            'ecs': edns['ecs'], 'ede': edns['ede'],
            'dnssec_ok': edns['do'], 'other_edns': edns['other']}


def validate_outbound_query(wire, spec, scenario, step):
    query = inspect_packet(wire, scenario, response=False)
    require(wire == peer_query(spec, scenario, step, query['id'], dnssec_ok=True),
            'native zero-denial peer query differs from current step fixture')
    return query


def capture(folder, binary, spec, original):
    processes = []
    scenarios = []
    raw = {'observer': None, 'daemon_process_id': None, 'rows': []}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(PEER)
        peer.settimeout(4)
        route = target(peer, '127.0.0.1')
        route['ecs'] = True
        with daemon(peer, views=[{'clients': '0.0.0.0/0', 'default': route}],
                    processes=processes, max_ecs_v4=spec['max_source'],
                    client_ms=1500, worker_ms=1000,
                    stale_secs=spec['stale_window']) as (client, _):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as observer:
                observer.bind(('127.0.0.1', 0))
                marker = b's05-zero-denial-observer'
                observer.sendto(marker, PEER)
                observed, source = peer.recvfrom(64)
                require(observed == marker and source == observer.getsockname(),
                        'native zero-denial peer observer control failed')
                raw['observer'] = {
                    'sent_hex': marker.hex(), 'received_hex': observed.hex(),
                    'source': f'{source[0]}:{source[1]}',
                    'expected_source': f'{observer.getsockname()[0]}:{observer.getsockname()[1]}',
                }
            for scenario_index, scenario in enumerate(spec['scenarios']):
                rows = []
                for step_index, step in enumerate(scenario['steps']):
                    if step_index == 2:
                        time.sleep(spec['expiry_wait_ms'] / 1000)
                    index = scenario_index * len(scenario['steps']) + step_index
                    query = client_query(spec, scenario, step, index)
                    require(digest(query) == original['result'][scenario_index]
                            ['rows'][step_index]['client_query_sha256'],
                            'native zero-denial original query hash differs before send')
                    client.send(query)
                    deadline = time.monotonic() + 2.5
                    peers = []
                    reply = None
                    peer_after_client = False
                    while reply is None:
                        remaining = deadline - time.monotonic()
                        require(remaining > 0, 'native zero-denial client timed out')
                        ready, _, _ = select.select([peer, client], [], [], remaining)
                        require(ready, 'native zero-denial peer/client timed out')
                        if peer in ready:
                            peers.append(respond_peer(peer, scenario, step, spec, original,
                                                      len(peers)))
                        if client in ready:
                            reply = client.recv(4096)
                    ready, _, _ = select.select([peer], [], [], spec['observation_ms'] / 1000)
                    if ready:
                        peers.append(respond_peer(peer, scenario, step, spec, original,
                                                  len(peers)))
                        peer_after_client = True
                    typed = inspect_packet(reply, scenario, int.from_bytes(query[:2], 'big'),
                                           response=True)
                    raw_row = {'scenario': scenario['kind'], 'id': step['id'],
                               'client_query_hex': query.hex(),
                               'client_response_hex': reply.hex(), 'peer': peers,
                               'peer_after_client': peer_after_client}
                    raw['rows'].append(raw_row)
                    (folder / 'raw.json').write_text(json.dumps(raw, indent=2) + '\n')
                    rows.append({'id': step['id'], 'client': typed,
                                 'client_query_sha256': digest(query),
                                 'client_response_sha256': digest(reply),
                                 'peer_requests': len(peers),
                                 'peer_after_client': peer_after_client,
                                 'peer': [{'query': item['query'],
                                           'reply_sha256': item['reply_sha256'],
                                           'original_peer_bytes_observed':
                                           item['original_peer_bytes_observed']}
                                          for item in peers]})
                scenarios.append({'scenario': scenario['kind'], 'name': scenario['name'],
                                  'direct_cache_state_observed': False, 'rows': rows})
    require(len(processes) == 1, 'native zero-denial daemon process missing')
    raw['daemon_process_id'] = processes[0].pid
    (folder / 'raw.json').write_text(json.dumps(raw, indent=2) + '\n')
    return processes[0].pid, {'observer_control': True,
                              'direct_cache_state_observed': False,
                              'in_process_regression':
                              'crates/tdns-resolver/src/pool/tests.rs::s05_stale_002_zero_ttl_denial_invalidates_overlapping_stale_scope',
                              'scenarios': scenarios}, sha(folder / 'raw.json')


def respond_peer(peer, scenario, step, spec, original, count):
    require(count < 2, 'native zero-denial peer work unbounded')
    wire, remote = peer.recvfrom(4096)
    require(remote[0] == '127.0.0.1' and 0 < remote[1] <= 65535,
            'native zero-denial peer source differs')
    query = validate_outbound_query(wire, spec, scenario, step)
    reply = peer_reply(spec, scenario, step, query['id'])
    expected = peer_reply(spec, scenario, step)
    source_row = next(row for trial in original['result'] if
                      trial['scenario'] == scenario['kind'] for row in trial['rows'] if
                      row['id'] == step['id'])
    if source_row['peer'] is not None:
        require(digest(expected) ==
                source_row['peer']['normalized_response_sha256'],
                'native zero-denial peer bytes not bound to original')
    peer.sendto(reply, remote)
    return {'query_hex': wire.hex(), 'response_hex': reply.hex(),
            'requester': f'{remote[0]}:{remote[1]}',
            'query': query, 'reply_sha256': digest(b'\0\0' + reply[2:]),
            'original_peer_bytes_observed': source_row['peer'] is not None}


def validate_raw(report, folder, spec, original):
    raw_name = report['provenance'].get('raw_capture_file', 'raw.json')
    require(type(raw_name) is str and Path(raw_name).name == raw_name,
            'native zero-denial raw capture filename is invalid')
    raw_path = folder / raw_name
    require(sha(raw_path) == report['provenance']['raw_capture_sha256'],
            'native zero-denial raw capture digest differs')
    raw = json.loads(raw_path.read_bytes())
    observer = raw.get('observer')
    marker = b's05-zero-denial-observer'.hex()
    require(raw.get('daemon_process_id') == report['process_id'] and
            type(observer) is dict and
            observer.get('sent_hex') == observer.get('received_hex') == marker and
            observer.get('source') == observer.get('expected_source') and
            observer['source'].startswith('127.0.0.1:') and
            len(raw.get('rows', [])) == 10,
            'native zero-denial raw observer or process differs')
    for scenario_index, (scenario, trial) in enumerate(zip(
            spec['scenarios'], report['result']['scenarios'], strict=True)):
        for step_index, (step, row) in enumerate(zip(
                scenario['steps'], trial['rows'], strict=True)):
            index = scenario_index * len(scenario['steps']) + step_index
            captured = raw['rows'][index]
            query = bytes.fromhex(captured['client_query_hex'])
            reply = bytes.fromhex(captured['client_response_hex'])
            require(captured['scenario'] == scenario['kind'] and
                    captured['id'] == step['id'] and
                    query == client_query(spec, scenario, step, index) and
                    digest(reply) == row['client_response_sha256'] and
                    inspect_packet(reply, scenario, int.from_bytes(query[:2], 'big'),
                                   response=True) == row['client'] and
                    captured['peer_after_client'] == row['peer_after_client'] and
                    len(captured['peer']) == row['peer_requests'],
                    'native zero-denial raw client/typed replay differs')
            for peer_index, (observed, typed) in enumerate(zip(
                    captured['peer'], row['peer'], strict=True)):
                peer_query_wire = bytes.fromhex(observed['query_hex'])
                peer_reply_bytes = bytes.fromhex(observed['response_hex'])
                parsed_query = validate_outbound_query(peer_query_wire, spec, scenario, step)
                expected_reply = peer_reply(spec, scenario, step, parsed_query['id'])
                expected_original = original['result'][scenario_index]['rows'][step_index]['peer']
                require(peer_index < 2 and
                        parsed_query == observed['query'] == typed['query'] and
                        peer_reply_bytes == expected_reply and
                        typed['reply_sha256'] == observed['reply_sha256'] ==
                        digest(b'\0\0' + peer_reply_bytes[2:]) and
                        typed['original_peer_bytes_observed'] ==
                        observed['original_peer_bytes_observed'] ==
                        (expected_original is not None),
                        'native zero-denial raw peer/typed replay differs')


def validate_report(report, folder=None, *, require_current=True):
    spec, original = inputs_and_reference()
    check_fixture(spec, original)
    provenance = report.get('provenance', {})
    require(report.get('case') == CASE and
            report.get('path') == '--resolver-config/udp' and
            report.get('process_id', 0) > 0 and
            provenance.get('source_committed') is True and
            provenance.get('rustc_version', '').startswith('rustc 1.99.1 ') and
            provenance.get('input_sha256') == sha(INPUT) and
            provenance.get('original_reference_sha256') == sha(ORIGINAL) and
            type(provenance.get('raw_capture_sha256')) is str and
            len(provenance['raw_capture_sha256']) == 64 and
            provenance.get('crates_tree_oid') == subprocess.check_output(
                ['git', 'rev-parse', provenance['source_commit'] + ':crates'],
                cwd=ROOT, text=True).strip() and
            type(provenance.get('daemon_executable_sha256')) is str and
            len(provenance['daemon_executable_sha256']) == 64 and
            report.get('controls_rejected') == list(CONTROLS),
            'native zero-denial report provenance differs')
    validate_sources(provenance['source_commit'], provenance['source_sha256'],
                     require_current=require_current)
    validate_runtime_source(provenance.get('runtime_source'), ROOT,
                            provenance['source_commit'], require_current=require_current)
    result = report.get('result', {})
    require(result.get('observer_control') is True and
            result.get('direct_cache_state_observed') is False and
            result.get('in_process_regression') ==
            'crates/tdns-resolver/src/pool/tests.rs::s05_stale_002_zero_ttl_denial_invalidates_overlapping_stale_scope' and
            len(result.get('scenarios', [])) == 2,
            'native zero-denial observer/state record differs')
    for scenario_index, (scenario, trial) in enumerate(zip(
            spec['scenarios'], result['scenarios'], strict=True)):
        require(trial['scenario'] == scenario['kind'] and
                trial['name'] == scenario['name'] and
                trial['direct_cache_state_observed'] is False and
                len(trial['rows']) == len(scenario['steps']),
                'native zero-denial scenario membership differs')
        for step_index, (step, row) in enumerate(zip(
                scenario['steps'], trial['rows'], strict=True)):
            index = scenario_index * len(scenario['steps']) + step_index
            require(row['id'] == step['id'] and
                    row['client_query_sha256'] ==
                    digest(client_query(spec, scenario, step, index)) and
                    type(row['peer_requests']) is int and
                    0 <= row['peer_requests'] <= 2 and
                    len(row['peer']) == row['peer_requests'] and
                    type(row['peer_after_client']) is bool,
                    'native zero-denial row identity or peer count differs')
            reply = row['client']
            require(reply['id'] == spec['first_id'] + index and
                    reply['flags'] & 0x8000 and
                    reply['rcode'] in (0, 2, 3) and
                    reply['answer'] in
                    (None, *(item['peer_answer'] for item in scenario['steps'])) and
                    (reply['answer_ttl'] is None or
                     type(reply['answer_ttl']) is int and
                     0 <= reply['answer_ttl'] <= 60) and
                    (reply['soa'] is None or
                     reply['soa']['owner'] == scenario['zone'] and
                     0 <= reply['soa']['ttl'] <= 60 and
                     reply['soa']['minimum'] == 0) and
                    (reply['ecs'] is None or
                     0 <= reply['ecs']['source'] <= 32 and
                     0 <= reply['ecs']['scope'] <= 32),
                    'native zero-denial client typed result invalid')
            for peer in row['peer']:
                expected = peer_reply(spec, scenario, step)
                original_peer = original['result'][scenario_index]['rows'][step_index]['peer']
                require(peer['reply_sha256'] == digest(expected) and
                        peer['original_peer_bytes_observed'] ==
                        (original_peer is not None) and
                        peer['query']['ecs'] is not None,
                        'native zero-denial peer reply or ECS evidence differs')
    if folder is not None:
        binary = Path(provenance['daemon_executable_path']).resolve()
        require(binary.is_relative_to(ROOT / '.reference/native-ecs-zero-denial-runs') and
                binary.is_file() and
                sha(binary) == provenance['daemon_executable_sha256'],
                'native zero-denial on-disk daemon executable digest differs')
        validate_raw(report, folder, spec, original)


def comparable(result):
    value = copy.deepcopy(result)
    for scenario in value['scenarios']:
        for row in scenario['rows']:
            row.pop('client_response_sha256')
            row['client'].pop('answer_ttl')
            if row['client']['soa'] is not None:
                row['client']['soa'].pop('ttl')
            for peer in row['peer']:
                peer['query']['id'] = 0
    return value


def ttl_values(result):
    values = []
    for scenario in result['scenarios']:
        for row in scenario['rows']:
            reply = row['client']
            values.append(reply['answer_ttl'])
            values.append(None if reply['soa'] is None else reply['soa']['ttl'])
    return values


def compare(first, second):
    require(first['process_id'] != second['process_id'],
            'native zero-denial daemon process reused')
    left = {key: value for key, value in first['provenance'].items()
            if key not in ('raw_capture_sha256', 'raw_capture_file')}
    right = {key: value for key, value in second['provenance'].items()
             if key not in ('raw_capture_sha256', 'raw_capture_file')}
    require(left == right,
            'native zero-denial source or executable provenance differs')
    require(comparable(first['result']) == comparable(second['result']),
            'native zero-denial independent typed result differs')
    left, right = ttl_values(first['result']), ttl_values(second['result'])
    require(len(left) == len(right) and all(
        (a is None and b is None) or
        (type(a) is int and type(b) is int and abs(a - b) <= 2)
        for a, b in zip(left, right, strict=True)),
        'native zero-denial independent TTL drift exceeds two seconds')


def differences(candidate, original, spec):
    result = []
    for scenario_index, (trial, reference) in enumerate(zip(
            candidate['result']['scenarios'], original['result'], strict=True)):
        for step_index, (row, expected) in enumerate(zip(
                trial['rows'], reference['rows'], strict=True)):
            native = row['client']
            baseline = expected['client']
            actual = {
                'rcode': native['rcode'], 'answer': native['answer'],
                'answer_ttl': native['answer_ttl'],
                'soa_ttl': None if native['soa'] is None else native['soa']['ttl'],
                'ecs_source': None if native['ecs'] is None else native['ecs']['source'],
                'ecs_scope': None if native['ecs'] is None else native['ecs']['scope'],
                'ede': native['ede'], 'peer_requests': row['peer_requests'],
            }
            prior = {
                'rcode': baseline['rcode'], 'answer': baseline['answer'],
                'answer_ttl': baseline['answer_ttl'],
                'soa_ttl': None if baseline['soa'] is None else baseline['soa']['ttl'],
                'ecs_source': baseline['ecs_source'],
                'ecs_scope': baseline['ecs_scope'],
                'ede': baseline['ede'], 'peer_requests': expected['peer_requests'],
            }
            for key in actual:
                if actual[key] != prior[key]:
                    result.append({'scenario': trial['scenario'],
                                   'step': row['id'], 'field': key,
                                   'original': prior[key], 'native': actual[key]})
            if row['peer'] and expected['peer'] is not None:
                original_query = inspect_packet(peer_query(spec,
                    spec['scenarios'][scenario_index],
                    spec['scenarios'][scenario_index]['steps'][step_index]),
                    spec['scenarios'][scenario_index], 0, response=False)
                native_query = row['peer'][0]['query']
                for key in ('ecs', 'dnssec_ok', 'other_edns'):
                    if native_query[key] != original_query[key]:
                        result.append({'scenario': trial['scenario'],
                                       'step': row['id'],
                                       'field': 'peer_query_' + key,
                                       'original': original_query[key],
                                       'native': native_query[key]})
    return result


def controls(first, second, *, require_current=True):
    def row(report, index):
        return report['result']['scenarios'][0]['rows'][index]

    def change_ecs(report):
        old = row(report, 2)['client']['ecs']
        row(report, 2)['client']['ecs'] = {
            'source': 24, 'scope': 30 if old is not None and old['scope'] == 31 else 31,
            'address': '198.51.100.0',
        }

    def change_peer_count(report, index):
        observed = row(report, index)
        observed['peer_requests'] = 1 if observed['peer_requests'] == 0 else 0

    edits = (
        lambda r: row(r, 0)['client'].__setitem__('answer', '192.0.2.250'),
        lambda r: row(r, 2)['client'].__setitem__('rcode', 15),
        change_ecs,
        lambda r: change_peer_count(r, 3),
        lambda r: change_peer_count(r, 4),
        lambda r: r['result'].__setitem__('observer_control', False),
    )
    for label, edit in zip(CONTROLS, edits, strict=False):
        changed = copy.deepcopy(second)
        edit(changed)
        try:
            compare(first, changed)
        except ValueError as error:
            require('independent typed result differs' in str(error),
                    f'native zero-denial control rejected for wrong reason: {label}: {error}')
        else:
            raise ValueError(f'native zero-denial control accepted: {label}')
    changed = copy.deepcopy(second)
    changed['provenance']['source_sha256'][
        'tools/reference/replay_native_ecs_zero_denial.py'] = '0' * 64
    try:
        validate_report(changed, require_current=require_current)
    except ValueError as error:
        require('source digest differs' in str(error),
                f'native zero-denial source control rejected for wrong reason: {error}')
    else:
        raise ValueError(f'native zero-denial control accepted: {CONTROLS[6]}')
    changed = copy.deepcopy(second)
    changed['provenance']['daemon_executable_sha256'] = '0' * 64
    try:
        compare(first, changed)
    except ValueError as error:
        require('source or executable provenance differs' in str(error),
                f'native zero-denial executable control rejected for wrong reason: {error}')
    else:
        raise ValueError(f'native zero-denial control accepted: {CONTROLS[7]}')
    changed = copy.deepcopy(second)
    changed['process_id'] = first['process_id']
    try:
        compare(first, changed)
    except ValueError as error:
        require('daemon process reused' in str(error),
                f'native zero-denial process control rejected for wrong reason: {error}')
    else:
        raise ValueError(f'native zero-denial control accepted: {CONTROLS[8]}')


def pair_result(first, second, spec, original, first_sha, second_sha):
    return {
        'case': CASE, 'source_commit': first['provenance']['source_commit'],
        'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
        'process_ids': [first['process_id'], second['process_id']],
        'first_sha256': first_sha, 'second_sha256': second_sha,
        'differences_from_original': differences(first, original, spec),
        'direct_rust_daemon_cache_state_observed': False,
        'controls_rejected': list(CONTROLS),
    }


def validated_capture(first_path, second_path):
    first, second = [json.loads(path.read_bytes()) for path in
                     (first_path, second_path)]
    validate_report(first, first_path.parent)
    validate_report(second, second_path.parent)
    compare(first, second)
    controls(first, second)
    return first, second


def capture_paths(folder):
    folder = folder.resolve()
    require(folder.is_dir() and
            folder.is_relative_to(ROOT / '.reference/native-ecs-zero-denial-runs'),
            'native zero-denial export requires an ignored capture directory')
    paths = tuple(Path((folder / f'{part}.path').read_text().strip()).resolve()
                  for part in ('first', 'second'))
    require(paths[0] != paths[1] and all(
        path.name == 'comparison.json' and path.is_file() and
        path.is_relative_to(ROOT / '.reference/native-ecs-zero-denial-runs')
        for path in paths),
        'native zero-denial capture report paths differ')
    return paths


def public_report(report, raw_capture_file):
    public = copy.deepcopy(report)
    require(public['provenance'].pop('daemon_executable_path', None) is not None,
            'native zero-denial local executable path missing')
    public['provenance']['raw_capture_file'] = raw_capture_file
    return public


def encoded(document):
    return (json.dumps(document, indent=2) + '\n').encode()


def export_capture(capture_folder, output_folder, spec, original):
    first_path, second_path = capture_paths(capture_folder)
    first, second = validated_capture(first_path, second_path)
    raw_names = ('raw-a.json', 'raw-b.json')
    first_bytes, second_bytes = (encoded(public_report(report, raw_name))
                                 for report, raw_name in zip(
                                     (first, second), raw_names, strict=True))
    pair = pair_result(first, second, spec, original,
                       digest(first_bytes), digest(second_bytes))
    targets = {
        'candidate-a.json': first_bytes,
        'candidate-b.json': second_bytes,
        'comparison.json': encoded(pair),
        raw_names[0]: (first_path.parent / 'raw.json').read_bytes(),
        raw_names[1]: (second_path.parent / 'raw.json').read_bytes(),
    }
    output_folder.mkdir(parents=True, exist_ok=True)
    for name, data in targets.items():
        target_path = output_folder / name
        require(not target_path.exists() or target_path.read_bytes() == data,
                f'native zero-denial export would replace different evidence: {name}')
    for name, data in targets.items():
        (output_folder / name).write_bytes(data)
    verify_export(output_folder, spec, original, require_current=True)
    return {name: digest(data) for name, data in targets.items()}


def verify_export(folder, spec, original, *, require_current=True):
    first_path, second_path, pair_path = (folder / name for name in
        ('candidate-a.json', 'candidate-b.json', 'comparison.json'))
    first, second = [json.loads(path.read_bytes()) for path in
                     (first_path, second_path)]
    require('daemon_executable_path' not in first['provenance'] and
            'daemon_executable_path' not in second['provenance'],
            'native zero-denial exported reports contain a local executable path')
    validate_report(first, require_current=require_current)
    validate_report(second, require_current=require_current)
    compare(first, second)
    controls(first, second, require_current=require_current)
    expected = pair_result(first, second, spec, original,
                           sha(first_path), sha(second_path))
    require(pair_path.read_bytes() == encoded(expected),
            'native zero-denial exported pair or public file hashes differ')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', nargs='?')
    parser.add_argument('--check-fixture', action='store_true')
    parser.add_argument('--check-sources', action='store_true')
    parser.add_argument('--compare', nargs=2, type=Path)
    parser.add_argument('--export', nargs=2, type=Path,
                        metavar=('CAPTURE_DIR', 'OUTPUT_DIR'))
    parser.add_argument('--verify-export', type=Path, metavar='OUTPUT_DIR')
    args = parser.parse_args()
    spec, original = inputs_and_reference()
    fixture = check_fixture(spec, original)
    if args.check_fixture:
        print(json.dumps(fixture, indent=2))
        return
    if args.check_sources:
        commit, committed, digests = source_identity()
        require(committed, 'native zero-denial source is uncommitted')
        validate_sources(commit, digests)
        print(commit)
        return
    if args.export:
        print(json.dumps(export_capture(*args.export, spec, original), indent=2))
        return
    if args.verify_export:
        verify_export(args.verify_export, spec, original)
        print('Native zero-denial public evidence verified offline.')
        return
    if args.compare:
        first, second = validated_capture(*args.compare)
        print(json.dumps(pair_result(first, second, spec, original,
                                     sha(args.compare[0]), sha(args.compare[1])), indent=2))
        return
    require(args.binary is not None and Path.cwd().resolve() == ROOT,
            'native zero-denial capture needs tdnsd and repository root')
    isolated()
    binary = (ROOT / args.binary).resolve()
    require(binary.is_file(), 'native zero-denial executable missing')
    folder_root = ROOT / '.reference/native-ecs-zero-denial-runs'
    folder_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=folder_root))
    try:
        pid, result, raw_digest = capture(folder, binary, spec, original)
        commit, committed, digests = source_identity()
        report = {'case': CASE, 'path': '--resolver-config/udp',
                  'provenance': {
                      'source_commit': commit, 'source_committed': committed,
                      'source_sha256': digests,
                      'runtime_source': capture_runtime_source(ROOT, commit),
                      'crates_tree_oid': subprocess.check_output(
                          ['git', 'rev-parse', commit + ':crates'], cwd=ROOT,
                          text=True).strip(),
                      'daemon_executable_path': str(binary),
                      'daemon_executable_sha256': sha(binary),
                      'raw_capture_sha256': raw_digest,
                      'rustc_version': subprocess.check_output(
                          ['rustc', '+1.99.1', '--version'], text=True).strip(),
                      'input_sha256': sha(INPUT),
                      'original_reference_sha256': sha(ORIGINAL)},
                  'process_id': pid, 'result': result,
                  'controls_rejected': list(CONTROLS)}
        (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
        if committed:
            validate_report(report, folder)
        else:
            print('provisional native zero-denial source', file=sys.stderr)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
