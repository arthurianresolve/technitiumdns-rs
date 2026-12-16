#!/usr/bin/env python3
"""Compare pinned IPv6 ECS source cap, cold reply and warm cache scope."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_ecs import validate_provenance
from compare_resolver_ecs_cap_wire import normalize, packet
from compare_resolver_ecs_wire import ecs_option


CONTROLS = (
    'changed client A answer',
    'changed warm ECS scope',
    'changed peer query ECS source',
    'removed peer observer control',
    'added hidden peer request',
    'changed loaded assembly digest',
    'reused process',
)


def validate_trial(row, inputs, *, normalized=False):
    require(row['case'] == inputs['case'] == 'S05-ECS-001', 'IPv6 ECS cap case differs')
    require(inputs['client_address'] == '2001:db8:1:123::' and
            inputs['client_source'] == 64 and inputs['max_source'] == 56 and
            inputs['peer_scope'] == 128 and
            row['peer_requests'] == len(row['peers']) == 1,
            'IPv6 ECS cap peer count or source profile differs')
    first = inputs['first_id']
    cold = packet(row['cold']['query_hex'], row['cold']['response_hex'], inputs,
                  first, 64, 56, 128)
    warm = packet(row['warm']['query_hex'], row['warm']['response_hex'], inputs,
                  first + 1, 64, 64, 56)
    peer, = row['peers']
    query = bytes.fromhex(peer['query_hex'])
    reply = bytes.fromhex(peer['response_hex'])
    require(len(query) > 2 and len(reply) > 2 and query[:2] == reply[:2],
            'IPv6 ECS cap peer transaction ID differs')
    ident = struct.unpack_from('!H', query)[0]
    if normalized:
        require(ident == 0 and peer['requester'] == '127.0.0.1:*',
                'IPv6 ECS cap peer normalization differs')
    else:
        address, port = peer['requester'].rsplit(':', 1)
        require(address == '127.0.0.1' and port.isdecimal() and
                1 <= int(port) <= 65535, 'IPv6 ECS cap peer source differs')
    packet(peer['query_hex'], peer['response_hex'], inputs,
           ident, 56, 56, 128, peer=True)
    require(row['cache'] == {'address': inputs['answer'], 'ttl': inputs['ttl'],
                             'source': 64, 'scope': 56},
            'IPv6 ECS cap original cache state differs')
    return {'cold': cold, 'warm': warm, 'outbound_source': 56,
            'peer_requests': 1, 'cache': row['cache']}


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int and
            left['process'] > 0 and right['process'] > 0 and left['process'] != right['process'],
            'IPv6 ECS cap capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    for actual in (provenance, other):
        validate_provenance(actual, inputs, 'DnsServer UDP/Forwarder')
        require(actual['peer_observer_control'] is True and
                actual['max_source'] == 56 and
                actual['forwarder_peer'] == '127.0.0.11:53011' and
                actual['observation_ms'] == inputs['observation_ms'] == 50,
                'IPv6 ECS cap provenance or observer control differs')
    require(provenance == other, 'IPv6 ECS cap provenance differs')
    require(len(first_rows) == len(second_rows) == 1,
            'IPv6 ECS cap observation count differs')
    first_result = validate_trial(first_rows[0], inputs)
    require(validate_trial(second_rows[0], inputs) == first_result,
            'IPv6 ECS cap second process result differs')
    normalized_first, normalized_second = normalize(first_rows[0]), normalize(second_rows[0])
    require(normalized_first == normalized_second,
            'IPv6 ECS cap independent packet observations differ')
    validate_trial(normalized_first, inputs, normalized=True)
    return {'provenance': provenance, 'trial': normalized_first,
            'comparison': first_result,
            'normalization': {'peer_dns_id': 'zero the first two bytes after checking equality',
                              'peer_udp_source_port': 'replace valid 127.0.0.1 port with *'}}


def negative_controls(first, second, inputs):
    bad_answer = copy.deepcopy(second)
    wire = bad_answer[1][0]['cold']['response_hex']
    require(wire.count('c0000238') == 1, 'IPv6 ECS cap A control missing answer')
    bad_answer[1][0]['cold']['response_hex'] = wire.replace('c0000238', 'c0000263')
    bad_scope = copy.deepcopy(second)
    wire = bad_scope[1][0]['warm']['response_hex']
    address = ipaddress.ip_address(inputs['client_address'])
    option = ecs_option(address, 64, 56).hex()
    changed = ecs_option(address, 64, 128).hex()
    require(wire.count(option) == 1, 'IPv6 ECS cap warm scope control missing option')
    bad_scope[1][0]['warm']['response_hex'] = wire.replace(option, changed)
    bad_peer = copy.deepcopy(second)
    wire = bad_peer[1][0]['peers'][0]['query_hex']
    option = ecs_option(address, 56, 0).hex()
    changed = ecs_option(ipaddress.ip_address('2001:db8:1::'), 55, 0).hex()
    require(wire.count(option) == 1, 'IPv6 ECS cap peer source control missing option')
    bad_peer[1][0]['peers'][0]['query_hex'] = wire.replace(option, changed)
    no_observer = copy.deepcopy(second)
    no_observer[0]['peer_observer_control'] = False
    hidden_peer = copy.deepcopy(second)
    hidden_peer[1][0]['peer_requests'] = 2
    bad_digest = copy.deepcopy(second)
    bad_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    faults = (bad_answer, bad_scope, bad_peer, no_observer, hidden_peer,
              bad_digest, first)
    messages = ('client A answer differs', 'client ECS differs', 'peer ECS query differs',
                'provenance or observer control', 'peer count or source profile',
                'loaded assembly digest differs', 'independent processes')
    for label, fault, message in zip(CONTROLS, faults, messages, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'IPv6 ECS cap control failed for wrong reason: {error}')
        else:
            raise ValueError(f'IPv6 ECS cap negative control accepted: {label}')


def validate_reference(report, inputs, input_bytes):
    provenance = report['provenance']
    validate_provenance(provenance, inputs, 'DnsServer UDP/Forwarder')
    require(provenance['peer_observer_control'] is True and
            provenance['max_source'] == 56 and
            provenance['forwarder_peer'] == '127.0.0.11:53011' and
            provenance['observation_ms'] == inputs['observation_ms'] == 50,
            'stored IPv6 ECS cap provenance differs')
    require(validate_trial(report['trial'], inputs, normalized=True) == report['comparison']
            and report['controls_rejected'] == list(CONTROLS)
            and report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'stored IPv6 ECS cap result, controls or input digest differs')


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
    (args.run / 'resolver-ecs-v6-cap-wire-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"One IPv6 ECS source-cap trial matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
