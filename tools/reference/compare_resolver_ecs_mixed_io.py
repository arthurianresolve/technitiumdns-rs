#!/usr/bin/env python3
"""Compare pinned-original mixed TCP reset and unsolicited UDP ECS captures."""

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
    'added ECS to TCP query',
    'added ECS to UDP query',
    'removed unsolicited UDP ECS',
    'changed TCP peer query',
    'invented early client reply',
    'changed selected route',
    'removed positive observer control',
    'changed loaded assembly digest',
    'reused process identity',
    'changed TCP reset action',
    'invented direct cache entry',
)


def profile(inputs):
    require(inputs == {
        'case': 'S05-ECS-001',
        'name': 'mixed-io.unsolicited-ecs.lab.example.com',
        'server': '127.0.0.10:54058',
        'clients': ['127.0.0.31', '127.0.0.32'],
        'tcp_peer': '127.0.0.11:53011',
        'udp_peer': '127.0.0.12:53012',
        'first_id': 28624,
        'udp_limit': 1232,
        'ttl': 60,
        'ecs_address': '198.51.100.0',
        'ecs_source': 24,
        'ecs_scope': 24,
        'scoped_answer': '192.0.2.10',
        'hold_ms': 100,
        'observation_ms': 100,
    }, 'mixed-I/O unsolicited ECS input profile differs')


def validate(row, inputs, *, normalized=False):
    profile(inputs)
    require(type(row['process']) is int and row['process'] > 0 and
            row['runtime'] == '10.0.16' and row['culture'] == 'en-US' and
            row['path'] == 'DnsServer UDP/AdvancedForwarding mixed TCP failure and UDP ECS' and
            row['case_id'] == inputs['case'] and row['peer_observer_control'] is True and
            row['ecs_enabled'] is False and row['hold_ms'] == inputs['hold_ms'] and
            row['observation_ms'] == inputs['observation_ms'],
            'mixed-I/O provenance or observer control differs')
    loaded = {item['identity'].split(', ', 1)[0]: item['sha256']
              for item in row['assemblies']}
    require(len(row['assemblies']) == 4 and loaded == expected_assemblies(),
            'mixed-I/O loaded assembly digest differs')
    routes = [
        {'client': client, 'shadow': '127.0.0.0/8', 'public_ecs': False,
         'routes': [
             {'protocol': 'Tcp', 'endpoint': inputs['tcp_peer'], 'validation': False},
             {'protocol': 'Udp', 'endpoint': inputs['udp_peer'], 'validation': False},
         ]}
        for client in inputs['clients']
    ]
    require(row['route_traces'] == routes, 'mixed-I/O selected route differs')
    require(row['answered_before_udp'] is False,
            'mixed-I/O early-response observation differs')
    question = question_wire(inputs['name'])
    for offset, field in enumerate(('first', 'warm')):
        item = row[field]
        ident = inputs['first_id'] + offset
        endpoint(item['client'], inputs['clients'][offset], normalized=normalized)
        require(item['id'] == ident and item['query_hex'] ==
                packet(ident, 0x0100, question, inputs['udp_limit']),
                'mixed-I/O client query differs')
        require(item['response_hex'] == packet(ident, 0x8180, question,
                inputs['udp_limit'], answer=(inputs['ttl'], inputs['scoped_answer'])),
                'mixed-I/O client response differs')
    tcp = row['first_tcp']
    udp = row['first_udp']
    require(tcp['peer'] == inputs['tcp_peer'] and udp['peer'] == inputs['udp_peer'],
            'mixed-I/O peer identity differs')
    endpoint(tcp['requester'], '127.0.0.1', normalized=normalized)
    endpoint(udp['requester'], '127.0.0.1', normalized=normalized)
    require(tcp['failure'] == 'reset_after_query', 'mixed-I/O TCP reset action differs')
    tcp_query = bytes.fromhex(tcp['query_hex'])
    udp_query = bytes.fromhex(udp['query_hex'])
    udp_reply = bytes.fromhex(udp['response_hex'])
    require(len(tcp_query) >= 2 and len(udp_query) >= 2 and len(udp_reply) >= 2 and
            udp_query[:2] == udp_reply[:2], 'mixed-I/O peer transaction ID differs')
    tcp_id = struct.unpack_from('!H', tcp_query)[0]
    udp_id = struct.unpack_from('!H', udp_query)[0]
    if normalized:
        require(tcp_id == udp_id == 0, 'mixed-I/O peer ID normalization differs')
    require(tcp['query_hex'] == packet(tcp_id, 0x0100, question, inputs['udp_limit']),
            'mixed-I/O TCP query differs')
    require(udp['query_hex'] == packet(udp_id, 0x0100, question, inputs['udp_limit']),
            'mixed-I/O UDP query differs')
    option = ecs_option(ipaddress.ip_address(inputs['ecs_address']),
                        inputs['ecs_source'], inputs['ecs_scope'])
    require(udp['response_hex'] == packet(udp_id, 0x8180, question,
            inputs['udp_limit'], answer=(inputs['ttl'], inputs['scoped_answer']),
            option=option), 'mixed-I/O UDP response differs')
    require(row['cache_lookup'] == {
        'address': None, 'ttl': None, 'ecs_source': None, 'ecs_scope': None,
    }, 'mixed-I/O direct core cache lookup differs')
    return {'peer_requests': {'tcp': 1, 'udp': 1, 'warm': 0},
            'client_answers': [inputs['scoped_answer']] * 2,
            'client_ecs': None, 'answered_before_udp': False,
            'direct_core_cache_address': None}


def normalize(row):
    result = copy.deepcopy(row)
    for field in ('first', 'warm'):
        result[field]['client'] = result[field]['client'].rsplit(':', 1)[0] + ':*'
    for field in ('first_tcp', 'first_udp'):
        peer = result[field]
        peer['requester'] = '127.0.0.1:*'
        peer['query_hex'] = '0000' + peer['query_hex'][4:]
        if 'response_hex' in peer:
            peer['response_hex'] = '0000' + peer['response_hex'][4:]
    return result


def compare(first, second, inputs):
    left = validate(first, inputs)
    right = validate(second, inputs)
    require(first['process'] != second['process'], 'mixed-I/O reused process identity')
    require(left == right, 'mixed-I/O typed observations differ')
    left_row, right_row = normalize(first), normalize(second)
    left_row.pop('process')
    right_row.pop('process')
    require(left_row == right_row, 'mixed-I/O independent observations differ')
    return {'provenance': {key: value for key, value in first.items()
                           if key not in ('process', 'route_traces', 'first', 'warm',
                                          'first_tcp', 'first_udp', 'cache_lookup')},
            'trial': left_row, 'comparison': left,
            'normalization': {
                'peer_dns_id': 'zero after checking each query-response pair',
                'socket_ports': 'replace valid 127.0.0.1, .31 and .32 ports with *',
            }}


def negative_controls(first, second, inputs):
    faults = []
    def changed(edit):
        bad = copy.deepcopy(second)
        edit(bad)
        faults.append(bad)
    changed(lambda d: d['first'].__setitem__('response_hex',
            d['first']['response_hex'].replace('c000020a', 'c0000214')))
    changed(lambda d: d['warm'].__setitem__('response_hex',
            d['warm']['response_hex'].replace('c000020a', 'c0000214')))
    changed(lambda d: d['first_tcp'].__setitem__('query_hex',
            d['first_tcp']['query_hex'] + '000b0008000700011818c63364'))
    changed(lambda d: d['first_udp'].__setitem__('query_hex',
            d['first_udp']['query_hex'] + '000b0008000700011818c63364'))
    changed(lambda d: d['first_udp'].__setitem__('response_hex',
            d['first_udp']['response_hex'][:-26] + '0000'))
    changed(lambda d: d['first_tcp'].__setitem__('query_hex',
            d['first_tcp']['query_hex'][:-4] + '0001'))
    changed(lambda d: d.__setitem__('answered_before_udp', True))
    changed(lambda d: d['route_traces'][0]['routes'][0].__setitem__('protocol', 'Udp'))
    changed(lambda d: d.__setitem__('peer_observer_control', False))
    changed(lambda d: d['assemblies'][0].__setitem__('sha256', '0' * 64))
    faults.append(first)
    changed(lambda d: d['first_tcp'].__setitem__('failure', 'clean_close'))
    changed(lambda d: d['cache_lookup'].__setitem__('address', '192.0.2.10'))
    reasons = (
        'client response differs', 'client response differs', 'TCP query differs',
        'UDP query differs', 'UDP response differs', 'TCP query differs',
        'early-response observation differs', 'selected route differs',
        'observer control differs', 'loaded assembly digest differs',
        'reused process identity', 'TCP reset action differs',
        'direct core cache lookup differs',
    )
    for label, fault, reason in zip(CONTROLS, faults, reasons, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(reason in str(error), f'wrong rejection for {label}: {error}')
        else:
            raise ValueError(f'mixed-I/O control accepted: {label}')


def validate_reference(report, inputs, input_bytes):
    profile(inputs)
    trial = copy.deepcopy(report['trial'])
    trial['process'] = 1
    provenance = {key: value for key, value in report['trial'].items()
                  if key not in ('route_traces', 'first', 'warm',
                                 'first_tcp', 'first_udp', 'cache_lookup')}
    require(validate(trial, inputs, normalized=True) == report['comparison'] and
            report['provenance'] == provenance and
            report['normalization'] == {
                'peer_dns_id': 'zero after checking each query-response pair',
                'socket_ports': 'replace valid 127.0.0.1, .31 and .32 ports with *',
            } and report['controls_rejected'] == list(CONTROLS) and
            report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'stored mixed-I/O comparison differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    first, second = [json.loads((args.run / f'{side}-0' / 'reference.jsonl').read_text())
                     for side in ('a', 'b')]
    result = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-ecs-mixed-io-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"One mixed-I/O trial matched in processes {first['process']} and {second['process']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
