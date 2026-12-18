#!/usr/bin/env python3
"""Compare a shorter-source ECS query from a socket inside a cached narrow scope."""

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
from compare_resolver_ecs_covering_client import normalize
from compare_resolver_ecs_wire import ecs_option


CONTROLS = (
    'changed client A answer', 'changed client ECS scope',
    'expired retained narrow entry', 'changed second peer ECS',
    'removed second peer request', 'changed socket source',
    'removed peer observer control', 'changed assembly digest', 'reused process',
)

PROFILES = {
    'lower-socket-client-covered-by-ecs': {
        'name': 'ecs-covering-lower.lab.example.com', 'max_source': 32,
        'first_id': 29200,
        'steps': [
            ('prime-lower-half', '198.51.100.8', '198.51.100.0', 25,
             '192.0.2.25', 25),
            ('lookup-lower-half', '198.51.100.8', '198.51.100.0', 24,
             '192.0.2.99', 0),
        ],
        'retained': [{'scope': '198.51.100.0/25', 'address': '192.0.2.25',
                      'ttl': 120, 'expired': False}],
        'wrong_source': '198.51.100.200:12345',
    },
    'lower-socket-client-covered-by-ecs-ipv6': {
        'name': 'ecs-v6-covering-lower.lab.example.com', 'max_source': 64,
        'first_id': 29600,
        'steps': [
            ('prime-lower-half', '2001:db8:1:100::8', '2001:db8:1:100::', 64,
             '192.0.2.25', 64),
            ('lookup-lower-half', '2001:db8:1:100::8', '2001:db8:1:100::', 56,
             '192.0.2.99', 0),
        ],
        'retained': [{'scope': '2001:db8:1:100::/64', 'address': '192.0.2.25',
                      'ttl': 120, 'expired': False}],
        'wrong_source': '[2001:db8:1:180::8]:12345',
    },
}


def validate_inputs(inputs):
    profile = PROFILES.get(inputs['variant'])
    require(profile is not None, 'lower-client variant differs')
    require(inputs['case'] == 'S05-ECS-001' and
            inputs['name'] == profile['name'] and
            inputs['ttl'] == 120 and inputs['udp_limit'] == 1232 and
            inputs['max_source'] == profile['max_source'] and
            inputs['first_id'] == profile['first_id'] and
            inputs['observation_ms'] == 50, 'lower-client input profile differs')
    require([(step['id'], step['client_bind'], step['address'], step['source'],
              step['peer_answer'], step['peer_scope']) for step in inputs['steps']] ==
            profile['steps'] and inputs['steps'][1]['require_peer'] is False,
            'lower-client schedule differs')


def validate_trial(trial, inputs, *, normalized=False):
    profile = PROFILES[inputs['variant']]
    require(trial['case'] == inputs['case'] and len(trial['rows']) == 2,
            'lower-client row count differs')
    require(trial['retained'] == profile['retained'],
            'lower-client retained entry differs')
    responses = []
    for index, (step, row) in enumerate(zip(inputs['steps'], trial['rows'], strict=True)):
        require(row['id'] == step['id'], 'lower-client step differs')
        address, sep, port = row['client_source'].rpartition(':')
        address = address.removeprefix('[').removesuffix(']')
        require(sep and address == step['client_bind'] and
                (port == '*' if normalized else port.isdecimal() and
                 1 <= int(port) <= 65535),
                'lower-client socket source differs')
        require(row['peer_requests'] == 1 and row['peer'] is not None,
                'lower-client peer count differs')
        profile = {'name': inputs['name'], 'client_address': step['address'],
                   'answer': step['peer_answer'], 'ttl': inputs['ttl'],
                   'udp_limit': inputs['udp_limit']}
        responses.append(packet(row['query_hex'], row['response_hex'], profile,
                                inputs['first_id'] + index, step['source'],
                                step['source'], step['peer_scope']))
        peer = row['peer']
        query, reply = bytes.fromhex(peer['query_hex']), bytes.fromhex(peer['response_hex'])
        require(len(query) >= 2 and reply[:2] == query[:2],
                'lower-client peer ID differs')
        peer_id = struct.unpack_from('!H', query)[0]
        if normalized:
            require(peer_id == 0 and peer['requester'] == '127.0.0.1:*',
                    'lower-client peer source differs')
        else:
            address, sep, port = peer['requester'].rpartition(':')
            require(sep and address == '127.0.0.1' and port.isdecimal() and
                    1 <= int(port) <= 65535, 'lower-client peer source differs')
        packet(peer['query_hex'], peer['response_hex'], profile, peer_id,
               step['source'], step['source'], step['peer_scope'], peer=True)
    return {'responses': responses, 'peer_requests': [1, 1],
            'retained_before_lookup': trial['retained']}


def compare(first, second, inputs):
    validate_inputs(inputs)
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int and
            left['process'] > 0 and right['process'] > 0 and
            left['process'] != right['process'],
            'lower-client capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    for actual in (provenance, other):
        validate_provenance(actual, inputs, 'DnsServer UDP/Forwarder')
        require(actual['peer_observer_control'] is True and
                actual['max_source'] == inputs['max_source'] and
                actual['forwarder_peer'] == '127.0.0.11:53011' and
                actual['observation_ms'] == 50,
                'lower-client provenance or observer control differs')
    require(provenance == other, 'lower-client provenance differs')
    require(len(first_rows) == len(second_rows) == 1,
            'lower-client observation count differs')
    result = validate_trial(first_rows[0], inputs)
    require(validate_trial(second_rows[0], inputs) == result,
            'lower-client independent results differ')
    normalized = normalize(first_rows[0])
    require(normalized == normalize(second_rows[0]),
            'lower-client independent packets differ')
    validate_trial(normalized, inputs, normalized=True)
    return {'provenance': provenance, 'trial': normalized, 'comparison': result,
            'normalization': {'peer_dns_id': 'zero after checking query-response equality',
                              'peer_udp_source_port': 'valid 127.0.0.1 port replaced with *',
                              'client_udp_source_port': 'valid bound-address port replaced with *'}}


def negative_controls(first, second, inputs):
    narrow, broad = inputs['steps']
    bad_answer = copy.deepcopy(second)
    wire = bad_answer[1][0]['rows'][1]['response_hex']
    old, new = ipaddress.ip_address('192.0.2.99').packed.hex(), ipaddress.ip_address('192.0.2.25').packed.hex()
    require(wire.count(old) == 1, 'lower-client answer control missing A')
    bad_answer[1][0]['rows'][1]['response_hex'] = wire.replace(old, new)
    bad_scope = copy.deepcopy(second)
    wire = bad_scope[1][0]['rows'][1]['response_hex']
    old = ecs_option(ipaddress.ip_address(broad['address']), broad['source'], 0).hex()
    new = ecs_option(ipaddress.ip_address(broad['address']),
                     broad['source'], narrow['source']).hex()
    require(wire.count(old) == 1, 'lower-client scope control missing ECS')
    bad_scope[1][0]['rows'][1]['response_hex'] = wire.replace(old, new)
    bad_retained = copy.deepcopy(second)
    bad_retained[1][0]['retained'][0]['expired'] = True
    bad_peer = copy.deepcopy(second)
    wire = bad_peer[1][0]['rows'][1]['peer']['query_hex']
    old = ecs_option(ipaddress.ip_address(broad['address']), broad['source'], 0).hex()
    new = ecs_option(ipaddress.ip_address(broad['address']), narrow['source'], 0).hex()
    require(wire.count(old) == 1, 'lower-client peer control missing ECS')
    bad_peer[1][0]['rows'][1]['peer']['query_hex'] = wire.replace(old, new)
    no_peer = copy.deepcopy(second)
    no_peer[1][0]['rows'][1]['peer_requests'] = 0
    bad_source = copy.deepcopy(second)
    bad_source[1][0]['rows'][1]['client_source'] = PROFILES[inputs['variant']]['wrong_source']
    no_observer = copy.deepcopy(second)
    no_observer[0]['peer_observer_control'] = False
    bad_digest = copy.deepcopy(second)
    bad_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    faults = (bad_answer, bad_scope, bad_retained, bad_peer, no_peer,
              bad_source, no_observer, bad_digest, first)
    messages = ('client A answer differs', 'client ECS differs',
                'retained entry differs', 'peer ECS query differs',
                'peer count differs', 'socket source differs',
                'provenance or observer control', 'loaded assembly digest differs',
                'independent processes')
    for label, fault, message in zip(CONTROLS, faults, messages, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'lower-client control failed for wrong reason: {label}: {error}')
        else:
            raise ValueError(f'lower-client negative control accepted: {label}')


def validate_reference(report, inputs, input_bytes):
    validate_inputs(inputs)
    validate_provenance(report['provenance'], inputs, 'DnsServer UDP/Forwarder')
    require(report['provenance']['peer_observer_control'] is True and
            report['provenance']['max_source'] == inputs['max_source'] and
            report['provenance']['forwarder_peer'] == '127.0.0.11:53011' and
            report['provenance']['observation_ms'] == 50 and
            validate_trial(report['trial'], inputs, normalized=True) == report['comparison'] and
            report['controls_rejected'] == list(CONTROLS) and
            report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'stored lower-client report differs')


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
    fixture = args.inputs.stem.removesuffix('-inputs')
    (args.run / f'{fixture}-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"One lower-client ECS schedule matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
