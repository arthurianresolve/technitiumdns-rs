#!/usr/bin/env python3
"""Compare a pinned TTL-zero stale refresh beside a disjoint live ECS scope."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_ecs_cap_wire import packet
from compare_resolver_ecs_wire import ecs_option
from policy_report_wire import record_sections


ROOT = Path(__file__).resolve().parents[2]
EXPECTED_INPUTS = {
    'case': 'S05-CACHE-ADMISSION-002',
    'name': 'scoped-refresh.example', 'ttl': 60, 'udp_limit': 1232,
    'first_id': 6610, 'observation_ms': 100, 'max_source': 24,
    'wait_before_lookup_ms': 1100, 'stale_refresh': True,
    'refresh_wait_ms': 600, 'client_timeout_ms': 2500,
    'forwarder_timeout_ms': 4000, 'stale_window': 20,
    'stale_answer_ttl': 30, 'expiry_reset_ttl': 10,
    'steps': [
        {'id': 'prime-first', 'address': '198.51.100.0', 'source': 25,
         'peer_answer': '192.0.2.1', 'peer_scope': 24, 'peer_ttl': 1,
         'require_peer': True},
        {'id': 'prime-disjoint', 'address': '198.51.101.0', 'source': 25,
         'peer_answer': '192.0.2.2', 'peer_scope': 24, 'peer_ttl': 60,
         'require_peer': True},
        {'id': 'refresh-first-zero', 'address': '198.51.100.0', 'source': 25,
         'peer_answer': '192.0.2.3', 'peer_scope': 24, 'peer_ttl': 0,
         'require_peer': True},
        {'id': 'warm-disjoint', 'address': '198.51.101.0', 'source': 25,
         'peer_answer': '192.0.2.9', 'peer_scope': 24, 'peer_ttl': 60,
         'require_peer': False},
        {'id': 'read-first-after-zero', 'address': '198.51.100.0', 'source': 25,
         'peer_answer': '192.0.2.4', 'peer_scope': 24, 'peer_ttl': 60,
         'require_peer': False},
    ],
}
CONTROLS = [
    'changed zero-TTL refresh answer', 'changed refresh client TTL',
    'changed warm disjoint ECS scope', 'changed retained zero-TTL state',
    'removed disjoint live state', 'changed refresh peer ECS',
    'added warm peer work', 'removed peer observer control',
    'changed loaded assembly digest', 'reused process',
]
ADDRESSES = ['192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.2', '192.0.2.4']
PEER_COUNTS = [1, 1, 1, 0, 1]


def header_check(header, inputs):
    require(header['culture'] == 'en-US' and header['runtime'] == '10.0.16'
            and header['path'] == 'DnsServer UDP/Forwarder'
            and header['case_id'] == inputs['case']
            and header['peer_observer_control'] is True
            and header['max_source'] == inputs['max_source']
            and header['forwarder_peer'] == '127.0.0.11:53011'
            and header['observation_ms'] == inputs['observation_ms'],
            'ECS stale provenance or observer control differs')
    assemblies = header['assemblies']
    names = [item['identity'].split(',')[0] for item in assemblies]
    require(len(assemblies) == 3 and set(names) ==
            {'DnsServerCore', 'TechnitiumLibrary.Net', 'DnsServerCore.ApplicationCommon'},
            'ECS stale assembly identities differ')
    build = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_text())
    core = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_text())
    expected_hashes = dict(build['build_sha256'])
    expected_hashes['DnsServerCore.ApplicationCommon'] = next(
        item['sha256'] for item in core['provenance']['assemblies']
        if item['identity'].startswith('DnsServerCore.ApplicationCommon, '))
    require(all(item['sha256'] == expected_hashes[item['identity'].split(',')[0]]
                for item in assemblies), 'ECS stale loaded assembly digest differs')


def cache_entry(scope, address, ttl, original_ttl, stale, expired):
    return {'scope': scope, 'address': address, 'ttl': ttl,
            'original_ttl': original_ttl, 'stale': stale, 'expired': expired}


def expected_cache(index):
    scope_first, scope_other = '198.51.100.0/24', '198.51.101.0/24'
    first = [
        cache_entry(scope_first, '192.0.2.1', 1, 1, False, False),
        cache_entry(scope_first, '192.0.2.1', 1, 1, False, False),
        cache_entry(scope_first, '192.0.2.3', 30, 0, True, True),
        cache_entry(scope_first, '192.0.2.3', 30, 0, True, True),
        cache_entry(scope_first, '192.0.2.4', 60, 60, False, False),
    ][index]
    result = [first]
    if index > 0:
        result.append(cache_entry(scope_other, '192.0.2.2', 60 if index == 1 else 59,
                                  60, False, False))
    return result


def canonical_cache(records, index):
    result = copy.deepcopy(records)
    for record in result:
        if record['scope'] == '198.51.101.0/24' and index >= 2:
            require(type(record['ttl']) is int and 58 <= record['ttl'] <= 60,
                    'ECS stale disjoint retained TTL is outside aging bound')
            record['ttl'] = 59
    require(result == expected_cache(index), f'ECS stale cache state differs after step {index}')
    return result


def canonical_before(records):
    result = copy.deepcopy(records)
    for record in result:
        if record['scope'] == '198.51.101.0/24':
            require(type(record['ttl']) is int and 58 <= record['ttl'] <= 60,
                    'ECS stale pre-refresh disjoint TTL is outside aging bound')
            record['ttl'] = 59
    require(result == [
        {'scope': '198.51.100.0/24', 'address': '192.0.2.1', 'ttl': 30, 'expired': True},
        {'scope': '198.51.101.0/24', 'address': '192.0.2.2', 'ttl': 59, 'expired': False},
    ], 'ECS stale pre-refresh retained entries differ')
    return result


def response_ttl(wire):
    answers, authority, additional = record_sections(bytes.fromhex(wire))
    require(len(answers) == 1 and not authority and len(additional) == 1,
            'ECS stale response sections differ')
    return answers[0].ttl


def validate_trial(trial, inputs, *, normalized=False):
    require(inputs == EXPECTED_INPUTS, 'ECS stale input membership differs')
    require(set(trial) == {'case', 'rows', 'retained', 'wait_before_lookup_ms'}
            and trial['case'] == inputs['case']
            and trial['wait_before_lookup_ms'] == inputs['wait_before_lookup_ms']
            and len(trial['rows']) == len(inputs['steps']) == 5,
            'ECS stale trial membership differs')
    before = canonical_before(trial['retained'])
    responses, retained = [], []
    for index, (step, row) in enumerate(zip(inputs['steps'], trial['rows'], strict=True)):
        require(set(row) == {'id', 'query_hex', 'response_hex', 'peer_requests',
                             'peer', 'retained_after'} and row['id'] == step['id'],
                'ECS stale step identity or fields differ')
        ttl = response_ttl(row['response_hex'])
        if index == 3:
            require(type(ttl) is int and 58 <= ttl <= 60,
                    'ECS stale warm client TTL differs')
        else:
            require(ttl == [1, 60, 30, 59, 60][index],
                    'ECS stale client TTL differs')
        profile = {'name': inputs['name'], 'client_address': step['address'],
                   'answer': ADDRESSES[index], 'ttl': ttl, 'udp_limit': inputs['udp_limit']}
        response = packet(row['query_hex'], row['response_hex'], profile,
                          inputs['first_id'] + index, 25, 25 if index == 3 else 24, 24)
        require(type(row['peer_requests']) is int and
                row['peer_requests'] == PEER_COUNTS[index] and
                (row['peer'] is None) == (PEER_COUNTS[index] == 0),
                'ECS stale peer count differs')
        if row['peer'] is not None:
            peer = row['peer']
            query, reply = bytes.fromhex(peer['query_hex']), bytes.fromhex(peer['response_hex'])
            require(len(query) >= 2 and len(reply) >= 2 and query[:2] == reply[:2],
                    'ECS stale peer DNS IDs differ')
            peer_id = struct.unpack_from('!H', query)[0]
            if normalized:
                require(peer_id == 0 and peer['requester'] == '127.0.0.1:*',
                        'ECS stale peer normalization differs')
            else:
                address, port = peer['requester'].rsplit(':', 1)
                require(address == '127.0.0.1' and port.isdecimal() and
                        1 <= int(port) <= 65535, 'ECS stale peer requester differs')
            packet(peer['query_hex'], peer['response_hex'],
                   dict(profile, answer=step['peer_answer'], ttl=step['peer_ttl']),
                   peer_id, 24, 24, 24, peer=True)
        retained.append(canonical_cache(row['retained_after'], index))
        responses.append(response)
    return {'responses': responses, 'peer_requests': PEER_COUNTS,
            'retained_before_refresh': before, 'retained_after': retained}


def normalize(trial):
    result = copy.deepcopy(trial)
    result['retained'] = canonical_before(result['retained'])
    for index, row in enumerate(result['rows']):
        row['retained_after'] = canonical_cache(row['retained_after'], index)
        if index == 3:
            wire = bytearray.fromhex(row['response_hex'])
            answer = record_sections(wire)[0][0]
            wire[answer.offset - 6:answer.offset - 2] = struct.pack('!I', 59)
            row['response_hex'] = wire.hex()
        if row['peer'] is not None:
            for field in ('query_hex', 'response_hex'):
                row['peer'][field] = '0000' + row['peer'][field][4:]
            row['peer']['requester'] = '127.0.0.1:*'
    return result


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int
            and left['process'] > 0 and right['process'] > 0
            and left['process'] != right['process'],
            'ECS stale captures did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    header_check(provenance, inputs)
    header_check(other, inputs)
    require(provenance == other, 'ECS stale provenance differs between processes')
    require(len(first_rows) == len(second_rows) == 1,
            'ECS stale observation count differs')
    validate_trial(first_rows[0], inputs)
    validate_trial(second_rows[0], inputs)
    one, two = normalize(first_rows[0]), normalize(second_rows[0])
    require(one == two, 'ECS stale independent packets differ')
    comparison = validate_trial(one, inputs, normalized=True)
    return {'provenance': provenance, 'trial': one, 'comparison': comparison,
            'normalization': {'peer_dns_id': 'zero after verifying query-response equality',
                              'peer_udp_source_port': 'replace valid 127.0.0.1 port with *',
                              'warm_ttl': 'bound to 58..60 and normalize to 59',
                              'disjoint_cache_ttl': 'bound to 58..60 and normalize to 59'}}


def negative_controls(first, second, inputs):
    faults = []
    bad_answer = copy.deepcopy(second)
    wire = bad_answer[1][0]['rows'][2]['response_hex']
    require(wire.count('c0000203') == 1, 'ECS stale answer control lacks marker')
    bad_answer[1][0]['rows'][2]['response_hex'] = wire.replace('c0000203', 'c0000209')
    faults.append((bad_answer, 'client A answer differs'))
    bad_ttl = copy.deepcopy(second)
    row = bad_ttl[1][0]['rows'][2]
    wire = bytearray.fromhex(row['response_hex'])
    answer = record_sections(wire)[0][0]
    wire[answer.offset - 6:answer.offset - 2] = struct.pack('!I', 29)
    row['response_hex'] = wire.hex()
    faults.append((bad_ttl, 'client TTL differs'))
    bad_scope = copy.deepcopy(second)
    row = bad_scope[1][0]['rows'][3]
    wire = row['response_hex']
    option = ecs_option(ipaddress.ip_address(inputs['steps'][3]['address']), 25, 24).hex()
    changed = ecs_option(ipaddress.ip_address(inputs['steps'][3]['address']), 25, 0).hex()
    require(wire.count(option) == 1, 'ECS stale scope control lacks option')
    row['response_hex'] = wire.replace(option, changed)
    faults.append((bad_scope, 'client ECS differs'))
    bad_stale = copy.deepcopy(second)
    bad_stale[1][0]['rows'][2]['retained_after'][0]['original_ttl'] = 1
    faults.append((bad_stale, 'cache state differs'))
    no_disjoint = copy.deepcopy(second)
    no_disjoint[1][0]['rows'][3]['retained_after'].pop()
    faults.append((no_disjoint, 'cache state differs'))
    bad_peer = copy.deepcopy(second)
    row = bad_peer[1][0]['rows'][2]['peer']
    wire = row['query_hex']
    option = ecs_option(ipaddress.ip_address(inputs['steps'][2]['address']), 24, 0).hex()
    changed = ecs_option(ipaddress.ip_address('198.51.0.0'), 16, 0).hex()
    require(wire.count(option) == 1, 'ECS stale peer control lacks option')
    row['query_hex'] = wire.replace(option, changed)
    faults.append((bad_peer, 'peer ECS query differs'))
    hidden_peer = copy.deepcopy(second)
    hidden_peer[1][0]['rows'][3]['peer_requests'] = 1
    faults.append((hidden_peer, 'peer count differs'))
    no_observer = copy.deepcopy(second)
    no_observer[0]['peer_observer_control'] = False
    faults.append((no_observer, 'observer control differs'))
    bad_digest = copy.deepcopy(second)
    bad_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    faults.append((bad_digest, 'loaded assembly digest differs'))
    faults.append((first, 'independent processes'))
    for label, (fault, reason) in zip(CONTROLS, faults, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(reason in str(error), f'{label} failed for wrong reason: {error}')
        else:
            raise ValueError(f'ECS stale negative control accepted: {label}')


def validate_reference(report, inputs, input_bytes):
    require(inputs == EXPECTED_INPUTS
            and report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest()
            and report['controls_rejected'] == CONTROLS
            and report['normalization'] == {
                'peer_dns_id': 'zero after verifying query-response equality',
                'peer_udp_source_port': 'replace valid 127.0.0.1 port with *',
                'warm_ttl': 'bound to 58..60 and normalize to 59',
                'disjoint_cache_ttl': 'bound to 58..60 and normalize to 59'},
            'stored ECS stale input, normalization or controls differ')
    header_check(report['provenance'], inputs)
    require(validate_trial(report['trial'], inputs, normalized=True) == report['comparison'],
            'stored ECS stale comparison differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f'reference-{tag}.jsonl') for tag in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    report = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    report['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    report['controls_rejected'] = CONTROLS
    fixture = args.inputs.stem.removesuffix('-inputs')
    (args.run / f'{fixture}-comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'ECS stale TTL-zero matched processes {first[0]["process"]} and '
          f'{second[0]["process"]}; {len(CONTROLS)} controls rejected')


if __name__ == '__main__':
    main()
