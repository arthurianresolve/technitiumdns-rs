#!/usr/bin/env python3
"""Compare IPv4 and IPv6 broad-first concurrent ECS priming through the pinned resolver."""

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
from compare_resolver_ecs_overlap_live import normalize
from compare_resolver_ecs_wire import ecs_option


CONTROLS = [
    'changed selected A answer',
    'changed selected ECS scope',
    'expired retained narrow entry',
    'changed narrow peer query ECS',
    'hidden lookup peer request',
    'removed peer observer control',
    'changed loaded assembly digest',
    'reused process',
]
EXPECTED = {
    'case': 'S05-ECS-001',
    'name': 'ecs-overlap-concurrent.lab.example.com',
    'ttl': 120,
    'udp_limit': 1232,
    'max_source': 24,
    'first_id': 32300,
    'observation_ms': 50,
    'concurrent_priming': True,
    'steps': [
        {'id': 'prime-broad', 'address': '198.51.101.0', 'source': 24,
         'peer_answer': '192.0.2.16', 'peer_scope': 16},
        {'id': 'prime-narrow-in-flight', 'address': '198.51.100.0', 'source': 24,
         'peer_answer': '192.0.2.24', 'peer_scope': 24},
        {'id': 'lookup-inside-narrow', 'address': '198.51.100.0', 'source': 24,
         'peer_answer': '192.0.2.99', 'peer_scope': 0, 'require_peer': False},
    ],
}
EXPECTED_V6 = {
    'case': 'S05-ECS-001',
    'family': 6,
    'name': 'ecs-v6-overlap-concurrent.lab.example.com',
    'ttl': 120,
    'udp_limit': 1232,
    'max_source': 56,
    'first_id': 32320,
    'observation_ms': 50,
    'concurrent_priming': True,
    'steps': [
        {'id': 'prime-broad', 'address': '2001:db8:1:200::', 'source': 56,
         'peer_answer': '192.0.2.48', 'peer_scope': 48},
        {'id': 'prime-narrow-in-flight', 'address': '2001:db8:1:100::', 'source': 56,
         'peer_answer': '192.0.2.56', 'peer_scope': 56},
        {'id': 'lookup-inside-narrow', 'address': '2001:db8:1:100::', 'source': 56,
         'peer_answer': '192.0.2.99', 'peer_scope': 0, 'require_peer': False},
    ],
}
RETAINED = [
    {'scope': '198.51.0.0/16', 'address': '192.0.2.16', 'ttl': 120, 'expired': False},
    {'scope': '198.51.100.0/24', 'address': '192.0.2.24', 'ttl': 120, 'expired': False},
]
RETAINED_V6 = [
    {'scope': '2001:db8:1:100::/56', 'address': '192.0.2.56', 'ttl': 120, 'expired': False},
    {'scope': '2001:db8:1::/48', 'address': '192.0.2.48', 'ttl': 120, 'expired': False},
]
NORMALIZATION = {
    'peer_dns_id': 'zero after checking query-response equality',
    'peer_udp_source_port': 'replace valid 127.0.0.1 port with *',
}


def validate_header(header, inputs):
    validate_provenance(header, inputs, 'DnsServer UDP/Forwarder')
    require(header['peer_observer_control'] is True and
            header['max_source'] == inputs['max_source'] and
            header['forwarder_peer'] == '127.0.0.11:53011' and
            header['observation_ms'] == 50,
            'concurrent ECS observer or provenance differs')


def validate_trial(trial, inputs, *, normalized=False):
    ipv6 = inputs.get('family') == 6
    require(inputs == (EXPECTED_V6 if ipv6 else EXPECTED),
            'concurrent ECS input membership differs')
    require(trial['case'] == inputs['case'] and
            trial['concurrent_priming'] is True and len(trial['rows']) == 3,
            'concurrent ECS case, schedule or row count differs')
    retained = RETAINED_V6 if ipv6 else RETAINED
    require(trial['retained'] == retained, 'concurrent ECS retained entries differ')
    responses = []
    for index, (step, row) in enumerate(zip(inputs['steps'], trial['rows'], strict=True)):
        require(row['id'] == step['id'], 'concurrent ECS row identity differs')
        answer = step['peer_answer'] if index < 2 else ('192.0.2.48' if ipv6 else '192.0.2.16')
        scope = step['peer_scope'] if index < 2 else (48 if ipv6 else 16)
        profile = {'name': inputs['name'], 'client_address': step['address'],
                   'answer': answer, 'ttl': 120, 'udp_limit': 1232}
        responses.append(packet(row['query_hex'], row['response_hex'], profile,
                                inputs['first_id'] + index, step['source'], step['source'], scope))
        count = int(index < 2)
        require(row['peer_requests'] == count and (row['peer'] is None) == (count == 0),
                'concurrent ECS peer count differs')
        if not count:
            continue
        peer = row['peer']
        query = bytes.fromhex(peer['query_hex'])
        response = bytes.fromhex(peer['response_hex'])
        require(len(query) > 2 and len(response) > 2 and query[:2] == response[:2],
                'concurrent ECS peer transaction ID differs')
        peer_id = struct.unpack_from('!H', query)[0]
        if normalized:
            require(peer_id == 0 and peer['requester'] == '127.0.0.1:*',
                    'concurrent ECS normalized peer source differs')
        else:
            address, port = peer['requester'].rsplit(':', 1)
            require(address == '127.0.0.1' and port.isdecimal() and
                    1 <= int(port) <= 65535, 'concurrent ECS peer source differs')
        packet(peer['query_hex'], peer['response_hex'],
               dict(profile, answer=step['peer_answer']), peer_id,
               step['source'], step['source'], step['peer_scope'], peer=True)
    return {'responses': responses, 'peer_requests': [1, 1, 0], 'retained': retained}


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int and
            left['process'] > 0 and right['process'] > 0 and
            left['process'] != right['process'],
            'concurrent ECS captures reused a process')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    validate_header(provenance, inputs)
    validate_header(other, inputs)
    require(provenance == other, 'concurrent ECS provenance differs')
    require(len(first_rows) == len(second_rows) == 1,
            'concurrent ECS observation count differs')
    result = validate_trial(first_rows[0], inputs)
    require(validate_trial(second_rows[0], inputs) == result,
            'concurrent ECS second process result differs')
    normalized_first, normalized_second = normalize(first_rows[0]), normalize(second_rows[0])
    require(normalized_first == normalized_second,
            'concurrent ECS independent packet observations differ')
    validate_trial(normalized_first, inputs, normalized=True)
    return {'provenance': provenance, 'trial': normalized_first,
            'comparison': result, 'normalization': NORMALIZATION}


def negative_controls(first, second, inputs):
    faults = []
    ipv6 = inputs.get('family') == 6
    broad = '192.0.2.48' if ipv6 else '192.0.2.16'
    narrow = '192.0.2.56' if ipv6 else '192.0.2.24'
    broad_scope = 48 if ipv6 else 16
    narrow_scope = 56 if ipv6 else 24
    narrow_address = ipaddress.ip_address(inputs['steps'][1]['address'])
    changed_answer = copy.deepcopy(second)
    wire = changed_answer[1][0]['rows'][2]['response_hex']
    broad_wire = ipaddress.ip_address(broad).packed.hex()
    require(wire.count(broad_wire) == 1, 'concurrent ECS answer control missing A')
    changed_answer[1][0]['rows'][2]['response_hex'] = wire.replace(
        broad_wire, ipaddress.ip_address(narrow).packed.hex())
    faults.append((changed_answer, 'client A answer differs'))
    changed_scope = copy.deepcopy(second)
    wire = changed_scope[1][0]['rows'][2]['response_hex']
    old = ecs_option(narrow_address, narrow_scope, broad_scope).hex()
    new = ecs_option(narrow_address, narrow_scope, narrow_scope).hex()
    require(wire.count(old) == 1, 'concurrent ECS scope control missing ECS')
    changed_scope[1][0]['rows'][2]['response_hex'] = wire.replace(old, new)
    faults.append((changed_scope, 'client ECS differs'))
    expired = copy.deepcopy(second)
    expired[1][0]['retained'][1]['expired'] = True
    faults.append((expired, 'retained entries differ'))
    changed_peer = copy.deepcopy(second)
    wire = changed_peer[1][0]['rows'][1]['peer']['query_hex']
    old = ecs_option(narrow_address, narrow_scope, 0).hex()
    new = ecs_option(narrow_address, narrow_scope - 1, 0).hex()
    require(wire.count(old) == 1, 'concurrent ECS peer control missing ECS')
    changed_peer[1][0]['rows'][1]['peer']['query_hex'] = wire.replace(old, new)
    faults.append((changed_peer, 'peer ECS query differs'))
    hidden = copy.deepcopy(second)
    hidden[1][0]['rows'][2]['peer_requests'] = 1
    faults.append((hidden, 'peer count differs'))
    no_observer = copy.deepcopy(second)
    no_observer[0]['peer_observer_control'] = False
    faults.append((no_observer, 'observer or provenance differs'))
    bad_digest = copy.deepcopy(second)
    bad_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    faults.append((bad_digest, 'loaded assembly digest differs'))
    for label, (fault, message) in zip(CONTROLS[:-1], faults, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'{label} failed for wrong reason: {error}')
        else:
            raise ValueError(f'concurrent ECS control accepted: {label}')
    try:
        compare(first, first, inputs)
    except ValueError as error:
        require('reused a process' in str(error), 'reused process failed for wrong reason')
    else:
        raise ValueError('concurrent ECS reused-process control accepted')


def validate_reference(report, inputs, input_bytes):
    validate_header(report['provenance'], inputs)
    require(report['comparison'] == validate_trial(report['trial'], inputs, normalized=True)
            and report['normalization'] == NORMALIZATION
            and report['controls_rejected'] == CONTROLS
            and report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'stored concurrent ECS comparison, controls or input digest differs')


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
    stem = 'resolver-ecs-v6-overlap-concurrent' if inputs.get('family') == 6 else 'resolver-ecs-overlap-concurrent'
    (args.run / f'{stem}-comparison.json').write_text(
        json.dumps(report, indent=2) + '\n')
    print(f"One concurrent ECS schedule agreed in processes {first[0]['process']} "
          f"and {second[0]['process']}; {len(CONTROLS)} controls rejected")


if __name__ == '__main__':
    main()
