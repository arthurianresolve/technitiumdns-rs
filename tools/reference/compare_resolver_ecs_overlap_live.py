#!/usr/bin/env python3
"""Compare a live narrow/broad ECS cache schedule through the original resolver."""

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
from compare_resolver_ecs_wire import ecs_option


CONTROLS = (
    'changed selected A answer',
    'changed selected ECS scope',
    'expired retained narrow entry',
    'changed second peer query ECS',
    'added hidden lookup peer request',
    'removed peer observer control',
    'changed loaded assembly digest',
    'reused process',
)


def expected_schedule(inputs):
    if inputs.get('family', 4) == 6:
        require(inputs['family'] == 6 and inputs.get('variant') is None and
                inputs['max_source'] == 56,
                'live IPv6 ECS overlap family or maximum differs')
        return {'source': 56, 'max_source': 56, 'narrow_scope': 56,
                'narrow_storage_scope': 56, 'broad_scope': 48,
                'addresses': ['2001:db8:1:100::', '2001:db8:1:200::',
                              '2001:db8:1:100::'],
                'answers': ['192.0.2.56', '192.0.2.48', '192.0.2.99'],
                'retained': [
                    {'scope': '2001:db8:1:100::/56', 'address': '192.0.2.56',
                     'ttl': 120, 'expired': False},
                    {'scope': '2001:db8:1::/48', 'address': '192.0.2.48',
                     'ttl': 120, 'expired': False},
                ]}
    special = inputs.get('variant') == 'exact-source-covering'
    require(inputs.get('family', 4) == 4 and
            inputs.get('variant') in (None, 'exact-source-covering') and
            inputs['max_source'] == (32 if special else 24),
            'live IPv4 ECS overlap family, variant or maximum differs')
    return {'source': 24, 'max_source': inputs['max_source'],
            'narrow_scope': 32 if special else 24,
            'narrow_storage_scope': 24, 'broad_scope': 16,
            'addresses': ['198.51.100.0', '198.51.101.0', '198.51.100.0'],
            'answers': ['192.0.2.24', '192.0.2.16', '192.0.2.99'],
            'retained': [
                {'scope': '198.51.0.0/16', 'address': '192.0.2.16',
                 'ttl': 120, 'expired': False},
                {'scope': '198.51.100.0/24', 'address': '192.0.2.24',
                 'ttl': 120, 'expired': False},
            ]}


def validate_trial(trial, inputs, *, normalized=False):
    expected = expected_schedule(inputs)
    source = expected['source']
    require(trial['case'] == inputs['case'] == 'S05-ECS-001',
            'live ECS overlap case differs')
    require(inputs['ttl'] == 120 and
            len(inputs['steps']) == len(trial['rows']) == 3,
            'live ECS overlap input profile differs')
    expected_ids = ('prime-narrow', 'prime-broad-outside-narrow', 'lookup-inside-narrow')
    require(tuple(step['id'] for step in inputs['steps']) == expected_ids,
            'live ECS overlap step identity differs')
    require([step['address'] for step in inputs['steps']] == expected['addresses'] and
            [step['source'] for step in inputs['steps']] == [source] * 3 and
            [step['peer_scope'] for step in inputs['steps']] ==
            [expected['narrow_scope'], expected['broad_scope'], 0] and
            [step['peer_answer'] for step in inputs['steps']] == expected['answers'],
            'live ECS overlap schedule differs')
    require(trial['retained'] == expected['retained'],
            'live ECS overlap retained entries differ')
    observations = []
    for index, (step, row) in enumerate(zip(inputs['steps'], trial['rows'], strict=True)):
        require(row['id'] == step['id'], 'live ECS overlap row identity differs')
        expected_answer = expected['answers'][min(index, 1)]
        expected_scope = expected['narrow_scope'] if index == 0 else expected['broad_scope']
        profile = {'name': inputs['name'], 'client_address': step['address'],
                   'answer': expected_answer, 'ttl': inputs['ttl'],
                   'udp_limit': inputs['udp_limit']}
        ident = inputs['first_id'] + index
        observation = packet(row['query_hex'], row['response_hex'], profile,
                             ident, source, source, expected_scope)
        expected_count = 0 if index == 2 else 1
        require(row['peer_requests'] == expected_count and
                (row['peer'] is None) == (expected_count == 0),
                'live ECS overlap peer count differs')
        if expected_count:
            peer = row['peer']
            query = bytes.fromhex(peer['query_hex'])
            reply = bytes.fromhex(peer['response_hex'])
            require(len(query) > 2 and len(reply) > 2 and query[:2] == reply[:2],
                    'live ECS overlap peer transaction ID differs')
            peer_id = struct.unpack_from('!H', query)[0]
            if normalized:
                require(peer_id == 0 and peer['requester'] == '127.0.0.1:*',
                        'live ECS overlap peer normalization differs')
            else:
                address, port = peer['requester'].rsplit(':', 1)
                require(address == '127.0.0.1' and port.isdecimal() and
                        1 <= int(port) <= 65535,
                        'live ECS overlap peer source differs')
            peer_profile = dict(profile, answer=step['peer_answer'])
            packet(peer['query_hex'], peer['response_hex'], peer_profile,
                   peer_id, source, source, step['peer_scope'], peer=True)
        observations.append(observation)
    return {'responses': observations, 'peer_requests': [1, 1, 0],
            'retained': trial['retained']}


def normalize(trial):
    result = copy.deepcopy(trial)
    for row in result['rows']:
        peer = row['peer']
        if peer is None:
            continue
        for field in ('query_hex', 'response_hex'):
            peer[field] = '0000' + peer[field][4:]
        peer['requester'] = '127.0.0.1:*'
    return result


def compare(first, second, inputs):
    expected = expected_schedule(inputs)
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int and
            left['process'] > 0 and right['process'] > 0 and left['process'] != right['process'],
            'live ECS overlap capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    for actual in (provenance, other):
        validate_provenance(actual, inputs, 'DnsServer UDP/Forwarder')
        require(actual['peer_observer_control'] is True and
                actual['max_source'] == expected['max_source'] and
                actual['forwarder_peer'] == '127.0.0.11:53011' and
                actual['observation_ms'] == inputs['observation_ms'] == 50,
                'live ECS overlap provenance or observer control differs')
    require(provenance == other, 'live ECS overlap provenance differs')
    require(len(first_rows) == len(second_rows) == 1,
            'live ECS overlap observation count differs')
    first_result = validate_trial(first_rows[0], inputs)
    require(validate_trial(second_rows[0], inputs) == first_result,
            'live ECS overlap second process result differs')
    left_trial, right_trial = normalize(first_rows[0]), normalize(second_rows[0])
    require(left_trial == right_trial, 'live ECS overlap independent packets differ')
    validate_trial(left_trial, inputs, normalized=True)
    return {'provenance': provenance, 'trial': left_trial,
            'comparison': first_result,
            'normalization': {'peer_dns_id': 'zero after checking query-response equality',
                              'peer_udp_source_port': 'replace valid 127.0.0.1 port with *'}}


def negative_controls(first, second, inputs):
    expected = expected_schedule(inputs)
    source = expected['source']
    bad_answer = copy.deepcopy(second)
    wire = bad_answer[1][0]['rows'][2]['response_hex']
    broad_answer = ipaddress.ip_address(expected['answers'][1]).packed.hex()
    narrow_answer = ipaddress.ip_address(expected['answers'][0]).packed.hex()
    require(wire.count(broad_answer) == 1, 'live ECS answer control missing A')
    bad_answer[1][0]['rows'][2]['response_hex'] = wire.replace(broad_answer, narrow_answer)
    bad_scope = copy.deepcopy(second)
    wire = bad_scope[1][0]['rows'][2]['response_hex']
    option = ecs_option(ipaddress.ip_address(expected['addresses'][0]),
                        source, expected['broad_scope']).hex()
    changed = ecs_option(ipaddress.ip_address(expected['addresses'][0]),
                         source, expected['narrow_scope']).hex()
    require(wire.count(option) == 1, 'live ECS scope control missing option')
    bad_scope[1][0]['rows'][2]['response_hex'] = wire.replace(option, changed)
    bad_retained = copy.deepcopy(second)
    narrow = next(row for row in bad_retained[1][0]['retained']
                  if row['scope'].endswith(f"/{expected['narrow_storage_scope']}"))
    narrow['expired'] = True
    bad_peer = copy.deepcopy(second)
    wire = bad_peer[1][0]['rows'][1]['peer']['query_hex']
    option = ecs_option(ipaddress.ip_address(expected['addresses'][1]), source, 0).hex()
    shorter = ipaddress.ip_network(f"{expected['addresses'][1]}/{source - 1}",
                                   strict=False).network_address
    changed = ecs_option(shorter, source - 1, 0).hex()
    require(wire.count(option) == 1, 'live ECS peer control missing option')
    bad_peer[1][0]['rows'][1]['peer']['query_hex'] = wire.replace(option, changed)
    hidden_peer = copy.deepcopy(second)
    hidden_peer[1][0]['rows'][2]['peer_requests'] = 1
    no_observer = copy.deepcopy(second)
    no_observer[0]['peer_observer_control'] = False
    bad_digest = copy.deepcopy(second)
    bad_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    faults = (bad_answer, bad_scope, bad_retained, bad_peer, hidden_peer,
              no_observer, bad_digest, first)
    messages = ('client A answer differs', 'client ECS differs',
                'retained entries differ', 'peer ECS query differs',
                'peer count differs', 'provenance or observer control',
                'loaded assembly digest differs', 'independent processes')
    for label, fault, message in zip(CONTROLS, faults, messages, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'live ECS control failed for wrong reason: {error}')
        else:
            raise ValueError(f'live ECS negative control accepted: {label}')


def validate_reference(report, inputs, input_bytes):
    expected = expected_schedule(inputs)
    provenance = report['provenance']
    validate_provenance(provenance, inputs, 'DnsServer UDP/Forwarder')
    require(provenance['peer_observer_control'] is True and
            provenance['max_source'] == expected['max_source'] and
            provenance['forwarder_peer'] == '127.0.0.11:53011' and
            provenance['observation_ms'] == inputs['observation_ms'] == 50,
            'stored live ECS provenance differs')
    require(validate_trial(report['trial'], inputs, normalized=True) == report['comparison']
            and report['controls_rejected'] == list(CONTROLS)
            and report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'stored live ECS result, controls or input digest differs')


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
    print(f"One live ECS overlap schedule matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
