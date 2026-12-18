#!/usr/bin/env python3
"""Compare independent original multi-target replies to unsolicited peer ECS."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import require
from compare_resolver_ecs_refused import packet
from compare_resolver_ecs_unsolicited import endpoint
from compare_resolver_ecs_wire import ecs_option, question_wire
from compare_resolver_views import expected_assemblies


CONTROLS = (
    'changed first client answer',
    'changed warm client answer',
    'added ECS to outbound peer query',
    'removed unsolicited peer ECS',
    'removed second peer query',
    'invented warm peer work',
    'changed selected route',
    'removed positive observer control',
    'changed loaded assembly digest',
    'reused process identity',
    'changed early-response observation',
)

ALL_INVALID_CONTROL = 'removed second unsolicited peer ECS'


def profile(inputs):
    common = {
        'case': 'S05-ECS-001',
        'server': '127.0.0.10:54058',
        'clients': ['127.0.0.31', '127.0.0.32'],
        'peers': ['127.0.0.11:53011', '127.0.0.12:53012'],
        'udp_limit': 1232,
        'ttl': 60,
        'ecs_address': '198.51.100.0',
        'ecs_source': 24,
        'ecs_scope': 24,
        'scoped_answer': '192.0.2.10',
        'hold_ms': 100,
        'warm_settle_ms': 100,
        'observation_ms': 100,
    }
    mixed = {**common, 'name': 'other.unsolicited-ecs.lab.example.com',
             'first_id': 28622, 'plain_answer': '192.0.2.20'}
    all_invalid = {**common, 'name': 'unsolicited-ecs.lab.example.com',
                   'first_id': 28620, 'all_invalid': True}
    require(inputs in (mixed, all_invalid),
            'multi-target unsolicited ECS input profile differs')


def validate(row, inputs, *, normalized=False):
    profile(inputs)
    require(type(row['process']) is int and row['process'] > 0 and
            row['runtime'] == '10.0.16' and row['culture'] == 'en-US' and
            row['path'] == 'DnsServer UDP/AdvancedForwarding multi-target' and
            row['case_id'] == inputs['case'] and
            row['peer_observer_control'] is True and row['ecs_enabled'] is False and
            row['hold_ms'] == inputs['hold_ms'] and
            row['warm_settle_ms'] == inputs['warm_settle_ms'] and
            row['observation_ms'] == inputs['observation_ms'],
            'multi-target unsolicited ECS provenance or observer control differs')
    loaded = {item['identity'].split(', ', 1)[0]: item['sha256']
              for item in row['assemblies']}
    require(len(row['assemblies']) == 4 and loaded == expected_assemblies(),
            'multi-target unsolicited ECS loaded assembly digest differs')
    expected_routes = [
        {'client': client, 'shadow': '127.0.0.0/8', 'public_ecs': False,
         'routes': [{'protocol': 'Udp', 'endpoint': peer, 'validation': False}
                    for peer in inputs['peers']]}
        for client in inputs['clients']
    ]
    require(row['route_traces'] == expected_routes,
            'multi-target unsolicited ECS selected route differs')
    require(row['answered_before_second_peer'] is True,
            'multi-target unsolicited ECS early-response observation differs')
    question = question_wire(inputs['name'])
    for offset, field in enumerate(('first', 'warm')):
        client = row[field]
        ident = inputs['first_id'] + offset
        endpoint(client['client'], inputs['clients'][offset], normalized=normalized)
        require(client['id'] == ident and client['query_hex'] ==
                packet(ident, 0x0100, question, inputs['udp_limit']),
                'multi-target unsolicited ECS client query differs')
        require(client['response_hex'] == packet(ident, 0x8180, question,
                inputs['udp_limit'], answer=(inputs['ttl'], inputs['scoped_answer'])),
                'multi-target unsolicited ECS client response differs')
    require(row['warm']['peer_requests'] == [],
            'multi-target unsolicited ECS warm peer work differs')
    require(len(row['first_peers']) == 2,
            'multi-target unsolicited ECS peer query count differs')
    for index, observed in enumerate(row['first_peers']):
        require(observed['peer'] == inputs['peers'][index],
                'multi-target unsolicited ECS peer identity differs')
        endpoint(observed['requester'], '127.0.0.1', normalized=normalized)
        query = bytes.fromhex(observed['query_hex'])
        response = bytes.fromhex(observed['response_hex'])
        require(len(query) >= 2 and len(response) >= 2 and query[:2] == response[:2],
                'multi-target unsolicited ECS peer transaction ID differs')
        ident = struct.unpack_from('!H', query)[0]
        if normalized:
            require(ident == 0, 'multi-target unsolicited ECS peer ID normalization differs')
        require(observed['query_hex'] ==
                packet(ident, 0x0100, question, inputs['udp_limit']),
                'multi-target unsolicited ECS outbound peer query differs')
        scoped = index == 0 or inputs.get('all_invalid', False)
        option = (ecs_option(ipaddress.ip_address(inputs['ecs_address']),
                             inputs['ecs_source'], inputs['ecs_scope'])
                  if scoped else b'')
        address = inputs['scoped_answer'] if scoped else inputs['plain_answer']
        require(observed['response_hex'] == packet(ident, 0x8180, question,
                inputs['udp_limit'], answer=(inputs['ttl'], address), option=option),
                'multi-target unsolicited ECS peer response differs')
    require(row['cache_lookup'] == {
        'address': None, 'ttl': None, 'ecs_source': None, 'ecs_scope': None,
    }, 'multi-target unsolicited ECS direct core cache lookup differs')
    return {
        'peer_requests': [2, 0],
        'client_answers': [inputs['scoped_answer'], inputs['scoped_answer']],
        'client_ecs': None,
        'first_response_before_second_peer': True,
        'direct_core_cache_address': None,
    }


def normalize(row):
    result = copy.deepcopy(row)
    for field in ('first', 'warm'):
        client = result[field]
        client['client'] = client['client'].rsplit(':', 1)[0] + ':*'
    for peer in result['first_peers']:
        peer['requester'] = '127.0.0.1:*'
        for field in ('query_hex', 'response_hex'):
            peer[field] = '0000' + peer[field][4:]
    return result


def compare(first, second, inputs):
    left = validate(first, inputs)
    right = validate(second, inputs)
    require(first['process'] != second['process'],
            'multi-target unsolicited ECS reused process identity')
    require(left == right, 'multi-target unsolicited ECS typed observations differ')
    normalized_first, normalized_second = normalize(first), normalize(second)
    normalized_first.pop('process')
    normalized_second.pop('process')
    require(normalized_first == normalized_second,
            'multi-target unsolicited ECS independent observations differ')
    return {'provenance': {key: value for key, value in first.items()
                           if key not in ('process', 'route_traces', 'first', 'warm',
                                          'first_peers', 'cache_lookup')},
            'trial': normalized_first, 'comparison': left,
            'normalization': {
                'peer_dns_id': 'zero after checking each query-response pair',
                'socket_ports': 'replace valid 127.0.0.1, .31 and .32 ports with *',
            }}


def negative_controls(first, second, inputs):
    faults = []
    bad = copy.deepcopy(second)
    bad['first']['response_hex'] = bad['first']['response_hex'].replace('c000020a', 'c0000214')
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad['warm']['response_hex'] = bad['warm']['response_hex'].replace('c000020a', 'c0000214')
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad['first_peers'][0]['query_hex'] += '000b0008000700011818c63364'
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad['first_peers'][0]['response_hex'] = bad['first_peers'][0]['response_hex'][:-26] + '0000'
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad['first_peers'].pop()
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad['warm']['peer_requests'].append({'peer': inputs['peers'][0]})
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad['route_traces'][0]['routes'][0]['endpoint'] = inputs['peers'][1]
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad['peer_observer_control'] = False
    faults.append(bad)
    bad = copy.deepcopy(second)
    bad['assemblies'][0]['sha256'] = '0' * 64
    faults.append(bad)
    faults.append(first)
    bad = copy.deepcopy(second)
    bad['answered_before_second_peer'] = False
    faults.append(bad)
    reasons = (
        'client response differs', 'client response differs',
        'outbound peer query differs', 'peer response differs',
        'peer query count differs', 'warm peer work differs',
        'selected route differs', 'observer control differs',
        'loaded assembly digest differs', 'reused process identity',
        'early-response observation differs',
    )
    if inputs.get('all_invalid', False):
        bad = copy.deepcopy(second)
        bad['first_peers'][1]['response_hex'] = bad['first_peers'][1]['response_hex'][:-26] + '0000'
        faults.append(bad)
    labels = (*CONTROLS, ALL_INVALID_CONTROL) if inputs.get('all_invalid', False) else CONTROLS
    reasons = (*reasons, 'peer response differs') if inputs.get('all_invalid', False) else reasons
    for label, fault, reason in zip(labels, faults, reasons, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(reason in str(error), f'wrong rejection for {label}: {error}')
        else:
            raise ValueError(f'multi-target unsolicited ECS control accepted: {label}')


def validate_reference(report, inputs, input_bytes):
    profile(inputs)
    trial = copy.deepcopy(report['trial'])
    trial['process'] = 1
    provenance = {key: value for key, value in report['trial'].items()
                  if key not in ('route_traces', 'first', 'warm',
                                 'first_peers', 'cache_lookup')}
    require(validate(trial, inputs, normalized=True) == report['comparison'] and
            report['provenance'] == provenance and
            report['normalization'] == {
                'peer_dns_id': 'zero after checking each query-response pair',
                'socket_ports': 'replace valid 127.0.0.1, .31 and .32 ports with *',
            } and
            report['controls_rejected'] == list((*CONTROLS, ALL_INVALID_CONTROL)
                                                if inputs.get('all_invalid', False) else CONTROLS) and
            report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'stored multi-target unsolicited ECS comparison differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    inputs_bytes = args.inputs.read_bytes()
    inputs = json.loads(inputs_bytes)
    first, second = [json.loads((args.run / f'{side}-0' / 'reference.jsonl').read_text())
                     for side in ('a', 'b')]
    result = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    result['input_sha256'] = hashlib.sha256(inputs_bytes).hexdigest()
    controls = (*CONTROLS, ALL_INVALID_CONTROL) if inputs.get('all_invalid', False) else CONTROLS
    result['controls_rejected'] = list(controls)
    (args.run / 'resolver-ecs-unsolicited-multi-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"One two-target unsolicited ECS trial matched in processes {first['process']} and {second['process']}")
    print(f'{len(controls)} negative controls rejected')


if __name__ == '__main__':
    main()
