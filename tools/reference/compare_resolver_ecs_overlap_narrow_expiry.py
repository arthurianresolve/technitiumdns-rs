#!/usr/bin/env python3
"""Compare a naturally expired narrow ECS entry against a live broad entry."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_ecs import validate_provenance
from compare_resolver_ecs_cap_wire import packet
from compare_resolver_ecs_wire import ecs_option, question_wire


CONTROLS = (
    'changed client A answer',
    'changed client ECS scope',
    'made broad entry expired',
    'made narrow entry live',
    'moved broad TTL outside observed bound',
    'moved client TTL outside observed bound',
    'changed peer query ECS',
    'added hidden third peer request',
    'removed peer observer control',
    'changed loaded assembly digest',
    'reused process',
)


def ttl_offset(name):
    return 12 + len(question_wire(name)) + 6


def client_ttl(wire_hex, name):
    wire = bytes.fromhex(wire_hex)
    offset = ttl_offset(name)
    require(len(wire) >= offset + 4, 'narrow expiry client reply truncated')
    return struct.unpack_from('!I', wire, offset)[0]


def validate_trial(trial, inputs, *, normalized=False):
    require(trial['case'] == inputs['case'] == 'S05-ECS-001' and
            trial['wait_before_lookup_ms'] == inputs['wait_before_lookup_ms'] == 1500,
            'narrow expiry case or wait differs')
    require(inputs['max_source'] == 24 and inputs['ttl'] == 5 and
            len(inputs['steps']) == len(trial['rows']) == 3 and
            [step['id'] for step in inputs['steps']] ==
            ['prime-expiring-narrow', 'prime-live-broad-outside-narrow',
             'lookup-inside-expired-narrow'] and
            [step['address'] for step in inputs['steps']] ==
            ['198.51.100.0', '198.51.101.0', '198.51.100.0'] and
            [step['source'] for step in inputs['steps']] == [24, 24, 24] and
            [step['peer_scope'] for step in inputs['steps']] == [24, 16, 0] and
            [step['peer_ttl'] for step in inputs['steps']] == [1, 5, 90] and
            [step['peer_answer'] for step in inputs['steps']] ==
            ['192.0.2.24', '192.0.2.16', '192.0.2.99'],
            'narrow expiry input profile differs')
    broad, narrow = trial['retained']
    require(broad['scope'] == '198.51.0.0/16' and
            broad['address'] == '192.0.2.16' and broad['expired'] is False,
            'live broad entry differs')
    require(narrow == {'scope': '198.51.100.0/24', 'address': '192.0.2.24',
                       'ttl': 30, 'expired': True},
            'expired narrow entry differs')
    if normalized:
        require(broad['ttl'] == '2..4', 'broad TTL normalization differs')
    else:
        require(type(broad['ttl']) is int and 2 <= broad['ttl'] <= 4,
                'live broad TTL outside observed bound')
    observations = []
    for index, (step, row) in enumerate(zip(inputs['steps'], trial['rows'], strict=True)):
        expected_count = 0 if index == 2 else 1
        require(row['id'] == step['id'] and row['peer_requests'] == expected_count and
                (row['peer'] is None) == (expected_count == 0),
                'narrow expiry peer count or row differs')
        ttl = step['peer_ttl'] if index < 2 else client_ttl(row['response_hex'], inputs['name'])
        if index == 2:
            require(ttl == 3 if normalized else 2 <= ttl <= 4,
                    'narrow expiry client TTL outside observed bound')
        profile = {'name': inputs['name'], 'client_address': step['address'],
                   'answer': step['peer_answer'] if index < 2 else '192.0.2.16',
                   'ttl': ttl, 'udp_limit': inputs['udp_limit']}
        ident = inputs['first_id'] + index
        observed = packet(row['query_hex'], row['response_hex'], profile,
                          ident, 24, 24, step['peer_scope'] if index < 2 else 16)
        if index == 2:
            observed['ttl'] = '2..4'
        observations.append(observed)
        if not expected_count:
            continue
        peer = row['peer']
        query = bytes.fromhex(peer['query_hex'])
        reply = bytes.fromhex(peer['response_hex'])
        require(len(query) > 2 and len(reply) > 2 and query[:2] == reply[:2],
                'narrow expiry peer transaction ID differs')
        peer_id = struct.unpack_from('!H', query)[0]
        if normalized:
            require(peer_id == 0 and peer['requester'] == '127.0.0.1:*',
                    'narrow expiry peer normalization differs')
        else:
            address, port = peer['requester'].rsplit(':', 1)
            require(address == '127.0.0.1' and port.isdecimal() and
                    1 <= int(port) <= 65535, 'narrow expiry peer source differs')
        peer_profile = dict(profile, answer=step['peer_answer'], ttl=step['peer_ttl'])
        packet(peer['query_hex'], peer['response_hex'], peer_profile,
               peer_id, 24, 24, step['peer_scope'], peer=True)
    return {'responses': observations, 'peer_requests': [1, 1, 0],
            'live_broad_ttl_range': [2, 4], 'expired_narrow_ttl': 30,
            'wait_before_lookup_ms': 1500}


def normalize(trial, name):
    result = copy.deepcopy(trial)
    result['retained'][0]['ttl'] = '2..4'
    third = result['rows'][2]
    wire = bytearray.fromhex(third['response_hex'])
    struct.pack_into('!I', wire, ttl_offset(name), 3)
    third['response_hex'] = wire.hex()
    for row in result['rows'][:2]:
        peer = row['peer']
        for field in ('query_hex', 'response_hex'):
            peer[field] = '0000' + peer[field][4:]
        peer['requester'] = '127.0.0.1:*'
    return result


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int and
            left['process'] > 0 and right['process'] > 0 and left['process'] != right['process'],
            'narrow expiry capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    for actual in (provenance, other):
        validate_provenance(actual, inputs, 'DnsServer UDP/Forwarder')
        require(actual['peer_observer_control'] is True and
                actual['max_source'] == 24 and
                actual['forwarder_peer'] == '127.0.0.11:53011' and
                actual['observation_ms'] == inputs['observation_ms'] == 50,
                'narrow expiry provenance or observer control differs')
    require(provenance == other, 'narrow expiry provenance differs')
    require(len(first_rows) == len(second_rows) == 1,
            'narrow expiry observation count differs')
    result = validate_trial(first_rows[0], inputs)
    require(validate_trial(second_rows[0], inputs) == result,
            'narrow expiry independent outcomes differ')
    a, b = normalize(first_rows[0], inputs['name']), normalize(second_rows[0], inputs['name'])
    require(a == b, 'narrow expiry independent packets differ')
    validate_trial(a, inputs, normalized=True)
    return {'provenance': provenance, 'trial': a, 'comparison': result,
            'normalization': {'peer_dns_id': 'zero after checking query-response equality',
                              'peer_udp_source_port': 'replace valid 127.0.0.1 port with *',
                              'broad_ttl': 'bound raw live TTL to 2..4 seconds',
                              'third_client_ttl': 'bound raw answer TTL to 2..4 seconds and encode 3'}}


def negative_controls(first, second, inputs):
    faults = []
    bad_answer = copy.deepcopy(second)
    wire = bad_answer[1][0]['rows'][2]['response_hex']
    require(wire.count('c0000210') == 1, 'narrow expiry answer control missing A')
    bad_answer[1][0]['rows'][2]['response_hex'] = wire.replace('c0000210', 'c0000218')
    faults.append((bad_answer, 'client A answer differs'))
    bad_scope = copy.deepcopy(second)
    wire = bad_scope[1][0]['rows'][2]['response_hex']
    option = ecs_option(ipaddress.ip_address('198.51.100.0'), 24, 16).hex()
    changed = ecs_option(ipaddress.ip_address('198.51.100.0'), 24, 24).hex()
    require(wire.count(option) == 1, 'narrow expiry scope control missing ECS')
    bad_scope[1][0]['rows'][2]['response_hex'] = wire.replace(option, changed)
    faults.append((bad_scope, 'client ECS differs'))
    broad_expired = copy.deepcopy(second)
    broad_expired[1][0]['retained'][0]['expired'] = True
    faults.append((broad_expired, 'live broad entry differs'))
    narrow_live = copy.deepcopy(second)
    narrow_live[1][0]['retained'][1]['expired'] = False
    faults.append((narrow_live, 'expired narrow entry differs'))
    bad_broad_ttl = copy.deepcopy(second)
    bad_broad_ttl[1][0]['retained'][0]['ttl'] = 5
    faults.append((bad_broad_ttl, 'live broad TTL outside observed bound'))
    bad_client_ttl = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_client_ttl[1][0]['rows'][2]['response_hex'])
    struct.pack_into('!I', wire, ttl_offset(inputs['name']), 5)
    bad_client_ttl[1][0]['rows'][2]['response_hex'] = wire.hex()
    faults.append((bad_client_ttl, 'narrow expiry client TTL outside observed bound'))
    bad_peer = copy.deepcopy(second)
    wire = bad_peer[1][0]['rows'][1]['peer']['query_hex']
    option = ecs_option(ipaddress.ip_address('198.51.101.0'), 24, 0).hex()
    changed = ecs_option(ipaddress.ip_address('198.51.100.0'), 23, 0).hex()
    require(wire.count(option) == 1, 'narrow expiry peer control missing ECS')
    bad_peer[1][0]['rows'][1]['peer']['query_hex'] = wire.replace(option, changed)
    faults.append((bad_peer, 'peer ECS query differs'))
    hidden_peer = copy.deepcopy(second)
    hidden_peer[1][0]['rows'][2]['peer_requests'] = 1
    faults.append((hidden_peer, 'narrow expiry peer count or row differs'))
    no_observer = copy.deepcopy(second)
    no_observer[0]['peer_observer_control'] = False
    faults.append((no_observer, 'narrow expiry provenance or observer control differs'))
    bad_digest = copy.deepcopy(second)
    bad_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    faults.append((bad_digest, 'loaded assembly digest differs'))
    faults.append((first, 'independent processes'))
    for label, (fault, message) in zip(CONTROLS, faults, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'narrow expiry control failed for wrong reason: {error}')
        else:
            raise ValueError(f'narrow expiry negative control accepted: {label}')


def validate_reference(report, inputs, input_bytes):
    provenance = report['provenance']
    validate_provenance(provenance, inputs, 'DnsServer UDP/Forwarder')
    require(provenance['peer_observer_control'] is True and
            provenance['max_source'] == 24 and
            provenance['forwarder_peer'] == '127.0.0.11:53011' and
            provenance['observation_ms'] == inputs['observation_ms'] == 50,
            'stored narrow expiry provenance differs')
    require(validate_trial(report['trial'], inputs, normalized=True) == report['comparison']
            and report['controls_rejected'] == list(CONTROLS)
            and report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'stored narrow expiry result, controls or input digest differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f'reference-{capture}.jsonl')
                     for capture in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    result = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-ecs-overlap-narrow-expiry-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"One natural narrow ECS expiry schedule matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
