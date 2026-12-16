#!/usr/bin/env python3
"""Compare source-zero ECS forwarding, cold reply and warm cache replay."""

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
    'changed client A answer',
    'added warm ECS option',
    'added peer query ECS option',
    'removed peer observer control',
    'added hidden peer request',
    'changed loaded assembly digest',
    'reused process',
)


def exchange(ident, question, limit, answer=None, option=b''):
    if answer is None:
        header = struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1)
        return (header + question + struct.pack('!BHHIH', 0, 41, limit, 0, len(option))
                + option).hex()
    header = struct.pack('!6H', ident, 0x8180, 1, 1, 0, 1)
    response = (header + question + b'\xc0\x0c' + struct.pack('!HHIH', 1, 1,
                answer[0], 4) + ipaddress.ip_address(answer[1]).packed)
    return (response + struct.pack('!BHHIH', 0, 41, limit, 0, len(option))
            + option).hex()


def validate_trial(row, inputs, *, normalized=False):
    require(row['case'] == inputs['case'] == 'S05-ECS-001', 'source-zero case differs')
    require(inputs['client_address'] == '0.0.0.0' and inputs['client_source'] ==
            inputs['max_source'] == 0 and inputs['peer_scope'] == 32,
            'source-zero input profile differs')
    require(row['peer_requests'] == len(row['peers']) == 1,
            'source-zero peer count differs')
    require(row['cache'] == {'address': None, 'ttl': None, 'source': None, 'scope': None},
            'source-zero direct cache observation differs')
    question = question_wire(inputs['name'])
    limit = inputs['udp_limit']
    answer = (inputs['ttl'], inputs['answer'])
    option = ecs_option(ipaddress.ip_address(inputs['client_address']), 0, 0)
    for offset, label, response_option in ((0, 'cold', option), (1, 'warm', b'')):
        ident = inputs['first_id'] + offset
        require(row[label]['query_hex'] == exchange(ident, question, limit, option=option),
                f'source-zero {label} client query differs')
        require(row[label]['response_hex'] == exchange(ident, question, limit, answer,
                                                      response_option),
                f'source-zero {label} client response differs')
    peer, = row['peers']
    query = bytes.fromhex(peer['query_hex'])
    response = bytes.fromhex(peer['response_hex'])
    require(len(query) >= 2 and len(response) >= 2 and query[:2] == response[:2],
            'source-zero peer transaction ID differs')
    ident = struct.unpack_from('!H', query)[0]
    if normalized:
        require(ident == 0 and peer['requester'] == '127.0.0.1:*',
                'source-zero peer normalization differs')
    else:
        address, port = peer['requester'].rsplit(':', 1)
        require(address == '127.0.0.1' and port.isdecimal() and
                1 <= int(port) <= 65535, 'source-zero peer source differs')
    require(peer['query_hex'] == exchange(ident, question, limit),
            'source-zero peer query differs')
    require(peer['response_hex'] == exchange(ident, question, limit, answer),
            'source-zero peer response differs')
    return {'outbound_ecs': None, 'cold_ecs': {'source': 0, 'scope': 0},
            'warm_ecs': None, 'peer_requests': 1, 'direct_cache': row['cache']}


def normalize(row):
    result = copy.deepcopy(row)
    peer, = result['peers']
    for field in ('query_hex', 'response_hex'):
        peer[field] = '0000' + peer[field][4:]
    peer['requester'] = '127.0.0.1:*'
    return result


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int and
            left['process'] > 0 and right['process'] > 0 and left['process'] != right['process'],
            'source-zero capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    for actual in (provenance, other):
        validate_provenance(actual, inputs, 'DnsServer UDP/Forwarder')
        require(actual['peer_observer_control'] is True and
                actual['max_source'] == 0 and
                actual['forwarder_peer'] == '127.0.0.11:53011' and
                actual['observation_ms'] == inputs['observation_ms'] == 50,
                'source-zero provenance or observer control differs')
    require(provenance == other, 'source-zero provenance differs')
    require(len(first_rows) == len(second_rows) == 1,
            'source-zero observation count differs')
    observation = validate_trial(first_rows[0], inputs)
    require(validate_trial(second_rows[0], inputs) == observation,
            'source-zero process observations differ')
    left_row, right_row = normalize(first_rows[0]), normalize(second_rows[0])
    require(left_row == right_row, 'source-zero independent packets differ')
    validate_trial(left_row, inputs, normalized=True)
    return {'provenance': provenance, 'trial': left_row, 'comparison': observation,
            'normalization': {'peer_dns_id': 'zero after checking query-response equality',
                              'peer_udp_source_port': 'replace valid 127.0.0.1 port with *'}}


def negative_controls(first, second, inputs):
    bad_answer = copy.deepcopy(second)
    wire = bad_answer[1][0]['cold']['response_hex']
    require(wire.count('c000020a') == 1, 'source-zero A control missing answer')
    bad_answer[1][0]['cold']['response_hex'] = wire.replace('c000020a', 'c0000263')
    bad_warm = copy.deepcopy(second)
    wire = bad_warm[1][0]['warm']['response_hex']
    require(wire.endswith('00002904d0000000000000'), 'source-zero warm control missing OPT')
    option = ecs_option(ipaddress.ip_address('0.0.0.0'), 0, 0).hex()
    bad_warm[1][0]['warm']['response_hex'] = wire[:-4] + '0008' + option
    bad_peer = copy.deepcopy(second)
    wire = bad_peer[1][0]['peers'][0]['query_hex']
    require(wire.endswith('00002904d0000000000000'), 'source-zero peer control missing OPT')
    bad_peer[1][0]['peers'][0]['query_hex'] = wire[:-4] + '0008' + option
    no_observer = copy.deepcopy(second)
    no_observer[0]['peer_observer_control'] = False
    hidden_peer = copy.deepcopy(second)
    hidden_peer[1][0]['peer_requests'] = 2
    bad_digest = copy.deepcopy(second)
    bad_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    faults = (bad_answer, bad_warm, bad_peer, no_observer, hidden_peer,
              bad_digest, first)
    messages = ('cold client response differs', 'warm client response differs',
                'peer query differs', 'provenance or observer control', 'peer count differs',
                'loaded assembly digest differs', 'independent processes')
    for label, fault, message in zip(CONTROLS, faults, messages, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'source-zero control failed for wrong reason: {error}')
        else:
            raise ValueError(f'source-zero negative control accepted: {label}')


def validate_reference(report, inputs, input_bytes):
    provenance = report['provenance']
    validate_provenance(provenance, inputs, 'DnsServer UDP/Forwarder')
    require(provenance['peer_observer_control'] is True and
            provenance['max_source'] == 0 and
            provenance['forwarder_peer'] == '127.0.0.11:53011' and
            provenance['observation_ms'] == inputs['observation_ms'] == 50,
            'stored source-zero provenance differs')
    require(validate_trial(report['trial'], inputs, normalized=True) == report['comparison']
            and report['controls_rejected'] == list(CONTROLS)
            and report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'stored source-zero result, controls or input digest differs')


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
    (args.run / 'resolver-ecs-zero-wire-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"One source-zero trial matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
