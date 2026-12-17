#!/usr/bin/env python3
"""Compare independent original resolver captures of ECS REFUSED fallback."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_ecs import validate_provenance
from compare_resolver_ecs_wire import ecs_option, question_wire


CONTROLS = (
    'changed client answer',
    'changed warm client ECS',
    'kept ECS on fallback peer query',
    'changed first peer response code',
    'added hidden peer request',
    'removed peer observer control',
    'changed loaded assembly digest',
    'reused process',
)


def packet(ident, flags, question, limit, *, answer=None, option=b''):
    header = struct.pack('!6H', ident, flags, 1, int(answer is not None), 0, 1)
    result = header + question
    if answer is not None:
        ttl, address = answer
        result += (b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, ttl, 4)
                   + ipaddress.ip_address(address).packed)
    return (result + struct.pack('!BHHIH', 0, 41, limit, 0, len(option)) + option).hex()


def validate_trial(trial, inputs, *, normalized=False):
    require(trial['case'] == inputs['case'] == 'S05-ECS-001' and
            inputs['client_address'] == '198.51.100.0' and
            inputs['client_source'] == inputs['max_source'] == 24 and
            inputs['answer'] == '192.0.2.55' and inputs['ttl'] == 60,
            'ECS REFUSED input profile differs')
    require(len(trial['rows']) == 2 and trial['peer_requests'] == 2,
            'ECS REFUSED total peer count differs')
    question = question_wire(inputs['name'])
    limit = inputs['udp_limit']
    option = ecs_option(ipaddress.ip_address(inputs['client_address']), 24, 0)
    answer = (inputs['ttl'], inputs['answer'])
    for offset, row in enumerate(trial['rows']):
        ident = inputs['first_id'] + offset
        require(row['id'] == ident and row['query_hex'] ==
                packet(ident, 0x0100, question, limit, option=option),
                'ECS REFUSED client query differs')
        require(row['response_hex'] ==
                packet(ident, 0x8180, question, limit, answer=answer, option=option),
                'ECS REFUSED client response differs')
        require(row['peer_requests'] == len(row['peers']) == (2 if offset == 0 else 0),
                'ECS REFUSED row peer count differs')
    first, fallback = trial['rows'][0]['peers']
    for index, peer in enumerate((first, fallback)):
        query = bytes.fromhex(peer['query_hex'])
        response = bytes.fromhex(peer['response_hex'])
        require(len(query) >= 2 and len(response) >= 2 and query[:2] == response[:2],
                'ECS REFUSED peer transaction ID differs')
        ident = struct.unpack_from('!H', query)[0]
        if normalized:
            require(ident == 0 and peer['requester'] == '127.0.0.1:*',
                    'ECS REFUSED peer normalization differs')
        else:
            address, port = peer['requester'].rsplit(':', 1)
            require(address == '127.0.0.1' and port.isdecimal() and
                    1 <= int(port) <= 65535, 'ECS REFUSED peer source differs')
        require(peer['refused'] is (index == 0), 'ECS REFUSED peer order differs')
        require(peer['query_hex'] == packet(ident, 0x0100, question, limit,
                                           option=option if index == 0 else b''),
                'ECS REFUSED peer query differs')
        require(peer['response_hex'] == packet(ident, 0x8185 if index == 0 else 0x8180,
                                              question, limit,
                                              answer=None if index == 0 else answer),
                'ECS REFUSED peer response differs')
    return {'peer_requests': [2, 0], 'first_peer_ecs_source': 24,
            'fallback_peer_ecs': None, 'client_rcodes': [0, 0],
            'client_answers': [inputs['answer']] * 2,
            'cold_and_warm_client_ecs': {'source': 24, 'scope': 0}}


def normalize(trial):
    result = copy.deepcopy(trial)
    for peer in result['rows'][0]['peers']:
        for field in ('query_hex', 'response_hex'):
            peer[field] = '0000' + peer[field][4:]
        peer['requester'] = '127.0.0.1:*'
    return result


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int and
            left['process'] > 0 and right['process'] > 0 and
            left['process'] != right['process'],
            'ECS REFUSED capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    for actual in (provenance, other):
        validate_provenance(actual, inputs, 'DnsServer UDP/Forwarder')
        require(actual['peer_observer_control'] is True and
                actual['max_source'] == 24 and
                actual['forwarder_peer'] == '127.0.0.11:53011' and
                actual['observation_ms'] == inputs['observation_ms'] == 50,
                'ECS REFUSED provenance or observer control differs')
    require(provenance == other, 'ECS REFUSED provenance differs')
    require(len(first_rows) == len(second_rows) == 1,
            'ECS REFUSED observation count differs')
    observation = validate_trial(first_rows[0], inputs)
    require(validate_trial(second_rows[0], inputs) == observation,
            'ECS REFUSED process observations differ')
    left_trial, right_trial = normalize(first_rows[0]), normalize(second_rows[0])
    require(left_trial == right_trial, 'ECS REFUSED independent packets differ')
    validate_trial(left_trial, inputs, normalized=True)
    return {'provenance': provenance, 'trial': left_trial, 'comparison': observation,
            'normalization': {'peer_dns_id': 'zero after checking each query-response pair',
                              'peer_udp_source_port': 'replace valid 127.0.0.1 port with *'}}


def negative_controls(first, second, inputs):
    faults = []
    bad = copy.deepcopy(second)
    wire = bad[1][0]['rows'][0]['response_hex']
    require(wire.count('c0000237') == 1, 'ECS REFUSED answer control missing A')
    bad[1][0]['rows'][0]['response_hex'] = wire.replace('c0000237', 'c0000238')
    faults.append(bad)
    bad = copy.deepcopy(second)
    wire = bad[1][0]['rows'][1]['response_hex']
    require(wire.endswith('0008000700011800c63364'), 'ECS REFUSED warm ECS control missing')
    bad[1][0]['rows'][1]['response_hex'] = wire[:-10] + '10' + wire[-8:]
    faults.append(bad)
    bad = copy.deepcopy(second)
    wire = bad[1][0]['rows'][0]['peers'][1]['query_hex']
    require(wire.endswith('00002904d0000000000000'), 'ECS REFUSED fallback control missing OPT')
    bad[1][0]['rows'][0]['peers'][1]['query_hex'] = wire[:-4] + '000b' + option_hex(inputs)
    faults.append(bad)
    bad = copy.deepcopy(second)
    wire = bad[1][0]['rows'][0]['peers'][0]['response_hex']
    bad[1][0]['rows'][0]['peers'][0]['response_hex'] = wire[:6] + '80' + wire[8:]
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad[1][0]['rows'][1]['peer_requests'] = 1
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad[0]['peer_observer_control'] = False
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad[0]['assemblies'][0]['sha256'] = '0' * 64
    faults.append(bad)
    faults.append(first)
    messages = ('client response differs', 'client response differs', 'peer query differs',
                'peer response differs', 'row peer count differs', 'observer control differs',
                'loaded assembly digest differs', 'independent processes')
    for label, fault, message in zip(CONTROLS, faults, messages, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'ECS REFUSED control failed for wrong reason: {label}: {error}')
        else:
            raise ValueError(f'ECS REFUSED negative control accepted: {label}')


def option_hex(inputs):
    return ecs_option(ipaddress.ip_address(inputs['client_address']), 24, 0).hex()


def validate_reference(report, inputs, input_bytes):
    validate_provenance(report['provenance'], inputs, 'DnsServer UDP/Forwarder')
    require(report['provenance']['peer_observer_control'] is True and
            report['provenance']['max_source'] == 24 and
            report['provenance']['forwarder_peer'] == '127.0.0.11:53011' and
            report['provenance']['observation_ms'] == inputs['observation_ms'] == 50,
            'stored ECS REFUSED provenance differs')
    require(validate_trial(report['trial'], inputs, normalized=True) == report['comparison'] and
            report['controls_rejected'] == list(CONTROLS) and
            report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'stored ECS REFUSED result, controls or input digest differs')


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
    (args.run / 'resolver-ecs-refused-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"One ECS REFUSED trial matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
