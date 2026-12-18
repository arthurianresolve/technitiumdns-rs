#!/usr/bin/env python3
"""Compare independent original replies to an unsolicited peer ECS option."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_ecs import validate_provenance
from compare_resolver_ecs_refused import packet
from compare_resolver_ecs_wire import ecs_option, question_wire


CONTROLS = (
    'changed client answer',
    'changed warm client answer',
    'added ECS to outbound peer query',
    'removed ECS from unsolicited peer response',
    'added hidden warm peer request',
    'changed cached answer',
    'removed peer observer control',
    'changed loaded assembly digest',
    'reused process',
)


def profile(inputs):
    require(inputs == {
        'case': 'S05-ECS-001',
        'name': 'unsolicited-ecs.lab.example.com',
        'first_id': 28620,
        'udp_limit': 1232,
        'ttl': 60,
        'ecs_address': '198.51.100.0',
        'ecs_source': 24,
        'ecs_scope': 24,
        'scoped_answer': '192.0.2.10',
        'plain_answer': '192.0.2.20',
        'observation_ms': 100,
    }, 'unsolicited ECS input profile differs')


def endpoint(value, address, *, normalized):
    host, port = value.rsplit(':', 1)
    require(host == address, 'unsolicited ECS socket address differs')
    if normalized:
        require(port == '*', 'unsolicited ECS socket normalization differs')
    else:
        require(port.isdecimal() and 1 <= int(port) <= 65535,
                'unsolicited ECS socket port differs')


def validate_trial(trial, inputs, *, normalized=False):
    profile(inputs)
    require(trial['case'] == inputs['case'] and len(trial['rows']) == 2 and
            trial['peer_requests'] == 1, 'unsolicited ECS trial count differs')
    question = question_wire(inputs['name'])
    answer = (inputs['ttl'], inputs['scoped_answer'])
    limit = inputs['udp_limit']
    for offset, row in enumerate(trial['rows']):
        ident = inputs['first_id'] + offset
        require(row['id'] == ident and row['query_hex'] ==
                packet(ident, 0x0100, question, limit),
                'unsolicited ECS client query differs')
        require(row['response_hex'] ==
                packet(ident, 0x8180, question, limit, answer=answer),
                'unsolicited ECS client response differs')
        endpoint(row['client'], f'127.0.0.{31 + offset}', normalized=normalized)
        require(row['peer_requests'] == len(row['peers']) == (1 if offset == 0 else 0),
                'unsolicited ECS row peer count differs')
    peer = trial['rows'][0]['peers'][0]
    query = bytes.fromhex(peer['query_hex'])
    response = bytes.fromhex(peer['response_hex'])
    require(len(query) >= 2 and len(response) >= 2 and query[:2] == response[:2],
            'unsolicited ECS peer transaction ID differs')
    ident = struct.unpack_from('!H', query)[0]
    if normalized:
        require(ident == 0, 'unsolicited ECS peer normalization differs')
    endpoint(peer['requester'], '127.0.0.1', normalized=normalized)
    require(peer['scoped'] is True and peer['query_hex'] ==
            packet(ident, 0x0100, question, limit),
            'unsolicited ECS peer query differs')
    option = ecs_option(ipaddress.ip_address(inputs['ecs_address']),
                        inputs['ecs_source'], inputs['ecs_scope'])
    require(peer['response_hex'] == packet(ident, 0x8180, question, limit,
                                          answer=answer, option=option),
            'unsolicited ECS peer response differs')
    require(trial['cache_lookup'] == {
        'address': inputs['scoped_answer'], 'ttl': inputs['ttl'],
        'ecs_source': None, 'ecs_scope': None,
    }, 'unsolicited ECS cache state differs')
    return {'peer_requests': [1, 0], 'client_rcodes': [0, 0],
            'client_answers': [inputs['scoped_answer']] * 2,
            'outbound_peer_ecs': None,
            'unsolicited_peer_ecs': {'source': 24, 'scope': 24},
            'client_ecs': None, 'cache_address': inputs['scoped_answer'],
            'cache_ecs': None}


def normalize(trial):
    result = copy.deepcopy(trial)
    for row in result['rows']:
        row['client'] = row['client'].rsplit(':', 1)[0] + ':*'
    peer = result['rows'][0]['peers'][0]
    for field in ('query_hex', 'response_hex'):
        peer[field] = '0000' + peer[field][4:]
    peer['requester'] = '127.0.0.1:*'
    return result


def compare(first, second, inputs, path='DnsServer UDP/Forwarder'):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int and
            left['process'] > 0 and right['process'] > 0 and
            left['process'] != right['process'],
            'unsolicited ECS capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    for actual in (provenance, other):
        validate_provenance(actual, inputs, path)
        require(actual['peer_observer_control'] is True and
                actual['ecs_enabled'] is False and
                actual['forwarder_peer'] == '127.0.0.11:53011' and
                actual['observation_ms'] == inputs['observation_ms'],
                'unsolicited ECS provenance or observer control differs')
    require(provenance == other, 'unsolicited ECS provenance differs')
    require(len(first_rows) == len(second_rows) == 1,
            'unsolicited ECS observation count differs')
    observation = validate_trial(first_rows[0], inputs)
    require(validate_trial(second_rows[0], inputs) == observation,
            'unsolicited ECS process observations differ')
    left_trial, right_trial = normalize(first_rows[0]), normalize(second_rows[0])
    require(left_trial == right_trial, 'unsolicited ECS independent packets differ')
    validate_trial(left_trial, inputs, normalized=True)
    return {'provenance': provenance, 'trial': left_trial,
            'comparison': observation,
            'normalization': {
                'peer_dns_id': 'zero after checking each query-response pair',
                'socket_ports': 'replace valid 127.0.0.1, .31 and .32 ports with *',
            }}


def negative_controls(first, second, inputs, path='DnsServer UDP/Forwarder'):
    faults = []
    bad = copy.deepcopy(second)
    wire = bad[1][0]['rows'][0]['response_hex']
    require(wire.count('c000020a') == 1, 'unsolicited ECS cold answer control missing A')
    bad[1][0]['rows'][0]['response_hex'] = wire.replace('c000020a', 'c0000214')
    faults.append(bad)
    bad = copy.deepcopy(second)
    wire = bad[1][0]['rows'][1]['response_hex']
    require(wire.count('c000020a') == 1, 'unsolicited ECS warm answer control missing A')
    bad[1][0]['rows'][1]['response_hex'] = wire.replace('c000020a', 'c0000214')
    faults.append(bad)
    bad = copy.deepcopy(second)
    wire = bad[1][0]['rows'][0]['peers'][0]['query_hex']
    bad[1][0]['rows'][0]['peers'][0]['query_hex'] = wire[:-4] + '000b' + \
        ecs_option(ipaddress.ip_address(inputs['ecs_address']), 24, 0).hex()
    faults.append(bad)
    bad = copy.deepcopy(second)
    wire = bad[1][0]['rows'][0]['peers'][0]['response_hex']
    require(wire.endswith('000b0008000700011818c63364'),
            'unsolicited ECS peer response control missing option')
    bad[1][0]['rows'][0]['peers'][0]['response_hex'] = wire[:-26] + '0000'
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad[1][0]['rows'][1]['peer_requests'] = 1
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad[1][0]['cache_lookup']['address'] = inputs['plain_answer']
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad[0]['peer_observer_control'] = False
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad[0]['assemblies'][0]['sha256'] = '0' * 64
    faults.append(bad)
    faults.append(first)
    messages = (
        'client response differs', 'client response differs',
        'peer query differs', 'peer response differs', 'row peer count differs',
        'cache state differs', 'observer control differs',
        'loaded assembly digest differs',
        'independent processes',
    )
    for label, fault, message in zip(CONTROLS, faults, messages, strict=True):
        try:
            compare(first, fault, inputs, path)
        except ValueError as error:
            require(message in str(error),
                    f'unsolicited ECS control failed for wrong reason: {label}: {error}')
        else:
            raise ValueError(f'unsolicited ECS negative control accepted: {label}')


def validate_reference(report, inputs, input_bytes, path='DnsServer UDP/Forwarder', extra_controls=()):
    profile(inputs)
    validate_provenance(report['provenance'], inputs, path)
    require(report['provenance']['peer_observer_control'] is True and
            report['provenance']['ecs_enabled'] is False and
            report['provenance']['forwarder_peer'] == '127.0.0.11:53011' and
            report['provenance']['observation_ms'] == inputs['observation_ms'],
            'stored unsolicited ECS provenance differs')
    require(validate_trial(report['trial'], inputs, normalized=True) ==
            report['comparison'] and
            report['controls_rejected'] == [*CONTROLS, *extra_controls] and
            report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'stored unsolicited ECS result, controls or input digest differs')
    if path == 'DnsServer UDP/DoT Forwarder':
        require(report['trial']['tls_handshakes'] == 1 and
                report['trial']['tls_names'] == ['localhost'],
                'stored unsolicited ECS DoT handshake differs')
    if path == 'DnsServer UDP/DoH Forwarder':
        require(report['trial']['http'] == [{
            'version': 'HTTP/2', 'method': 'POST', 'path': '/dns-query',
            'host': 'localhost', 'content_type': 'application/dns-message',
            'accept': 'application/dns-message',
        }], 'stored unsolicited ECS DoH request differs')
    if path == 'DnsServer UDP/DoQ Forwarder':
        require(report['trial']['quic_connections'] == 1 and
                report['trial']['alpn'] == 'doq',
                'stored unsolicited ECS DoQ connection differs')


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
    (args.run / 'resolver-ecs-unsolicited-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"One unsolicited ECS trial matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
