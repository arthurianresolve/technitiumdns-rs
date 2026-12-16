#!/usr/bin/env python3
"""Compare a naturally expired broad ECS entry against a live narrow entry."""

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
    'changed client A answer',
    'changed client ECS scope',
    'made broad entry live',
    'moved narrow TTL outside observed bound',
    'changed peer query ECS',
    'hid third peer request',
    'removed peer observer control',
    'changed loaded assembly digest',
    'reused process',
)


def validate_trial(trial, inputs, *, normalized=False):
    require(trial['case'] == inputs['case'] == 'S05-ECS-001' and
            trial['wait_before_lookup_ms'] == inputs['wait_before_lookup_ms'] == 1500,
            'expiry overlap case or wait differs')
    require(inputs['max_source'] == 24 and inputs['ttl'] == 5 and
            len(inputs['steps']) == len(trial['rows']) == 3,
            'expiry overlap input profile differs')
    require([step['id'] for step in inputs['steps']] ==
            ['prime-live-narrow', 'prime-expiring-broad-outside-narrow',
             'lookup-inside-live-narrow'] and
            [step['address'] for step in inputs['steps']] ==
            ['198.51.100.0', '198.51.101.0', '198.51.100.0'] and
            [step['source'] for step in inputs['steps']] == [24, 24, 24] and
            [step['peer_scope'] for step in inputs['steps']] == [24, 16, 0] and
            [step['peer_ttl'] for step in inputs['steps']] == [5, 1, 90] and
            [step['peer_answer'] for step in inputs['steps']] ==
            ['192.0.2.24', '192.0.2.16', '192.0.2.99'],
            'expiry overlap schedule differs')
    broad, narrow = trial['retained']
    require(broad == {'scope': '198.51.0.0/16', 'address': '192.0.2.16',
                      'ttl': 30, 'expired': True},
            'expired broad entry differs')
    require(narrow['scope'] == '198.51.100.0/24' and
            narrow['address'] == '192.0.2.24' and narrow['expired'] is False,
            'live narrow entry differs')
    if normalized:
        require(narrow['ttl'] == '2..4', 'narrow TTL normalization differs')
    else:
        require(type(narrow['ttl']) is int and 2 <= narrow['ttl'] <= 4,
                'live narrow TTL outside observed bound')
    observations = []
    for index, (step, row) in enumerate(zip(inputs['steps'], trial['rows'], strict=True)):
        require(row['id'] == step['id'] and row['peer_requests'] == 1 and
                row['peer'] is not None, 'expiry overlap peer count or row differs')
        profile = {'name': inputs['name'], 'client_address': step['address'],
                   'answer': step['peer_answer'], 'ttl': step['peer_ttl'],
                   'udp_limit': inputs['udp_limit']}
        ident = inputs['first_id'] + index
        observations.append(packet(row['query_hex'], row['response_hex'], profile,
                                   ident, 24, 24, step['peer_scope']))
        peer = row['peer']
        query = bytes.fromhex(peer['query_hex'])
        reply = bytes.fromhex(peer['response_hex'])
        require(len(query) > 2 and len(reply) > 2 and query[:2] == reply[:2],
                'expiry overlap peer transaction ID differs')
        peer_id = struct.unpack_from('!H', query)[0]
        if normalized:
            require(peer_id == 0 and peer['requester'] == '127.0.0.1:*',
                    'expiry overlap peer normalization differs')
        else:
            address, port = peer['requester'].rsplit(':', 1)
            require(address == '127.0.0.1' and port.isdecimal() and
                    1 <= int(port) <= 65535,
                    'expiry overlap peer source differs')
        packet(peer['query_hex'], peer['response_hex'], profile,
               peer_id, 24, 24, step['peer_scope'], peer=True)
    return {'responses': observations, 'peer_requests': [1, 1, 1],
            'expired_broad_ttl': 30, 'live_narrow_ttl_range': [2, 4],
            'wait_before_lookup_ms': 1500}


def normalize(trial):
    result = copy.deepcopy(trial)
    result['retained'][1]['ttl'] = '2..4'
    for row in result['rows']:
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
            'expiry overlap capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    for actual in (provenance, other):
        validate_provenance(actual, inputs, 'DnsServer UDP/Forwarder')
        require(actual['peer_observer_control'] is True and
                actual['max_source'] == 24 and
                actual['forwarder_peer'] == '127.0.0.11:53011' and
                actual['observation_ms'] == inputs['observation_ms'] == 50,
                'expiry overlap provenance or observer control differs')
    require(provenance == other, 'expiry overlap provenance differs')
    require(len(first_rows) == len(second_rows) == 1,
            'expiry overlap observation count differs')
    first_result = validate_trial(first_rows[0], inputs)
    require(validate_trial(second_rows[0], inputs) == first_result,
            'expiry overlap second process result differs')
    left_trial, right_trial = normalize(first_rows[0]), normalize(second_rows[0])
    require(left_trial == right_trial, 'expiry overlap independent packets differ')
    validate_trial(left_trial, inputs, normalized=True)
    return {'provenance': provenance, 'trial': left_trial,
            'comparison': first_result,
            'normalization': {'peer_dns_id': 'zero after checking query-response equality',
                              'peer_udp_source_port': 'replace valid 127.0.0.1 port with *',
                              'narrow_ttl': 'bound raw live TTL to 2..4 seconds'}}


def negative_controls(first, second, inputs):
    bad_answer = copy.deepcopy(second)
    wire = bad_answer[1][0]['rows'][2]['response_hex']
    require(wire.count('c0000263') == 1, 'expiry answer control missing A')
    bad_answer[1][0]['rows'][2]['response_hex'] = wire.replace('c0000263', 'c0000218')
    bad_scope = copy.deepcopy(second)
    wire = bad_scope[1][0]['rows'][2]['response_hex']
    option = ecs_option(ipaddress.ip_address('198.51.100.0'), 24, 0).hex()
    changed = ecs_option(ipaddress.ip_address('198.51.100.0'), 24, 24).hex()
    require(wire.count(option) == 1, 'expiry scope control missing ECS')
    bad_scope[1][0]['rows'][2]['response_hex'] = wire.replace(option, changed)
    broad_live = copy.deepcopy(second)
    broad_live[1][0]['retained'][0]['expired'] = False
    bad_ttl = copy.deepcopy(second)
    bad_ttl[1][0]['retained'][1]['ttl'] = 5
    bad_peer = copy.deepcopy(second)
    wire = bad_peer[1][0]['rows'][2]['peer']['query_hex']
    option = ecs_option(ipaddress.ip_address('198.51.100.0'), 24, 0).hex()
    changed = ecs_option(ipaddress.ip_address('198.51.100.0'), 23, 0).hex()
    require(wire.count(option) == 1, 'expiry peer control missing ECS')
    bad_peer[1][0]['rows'][2]['peer']['query_hex'] = wire.replace(option, changed)
    hidden_peer = copy.deepcopy(second)
    hidden_peer[1][0]['rows'][2]['peer_requests'] = 0
    no_observer = copy.deepcopy(second)
    no_observer[0]['peer_observer_control'] = False
    bad_digest = copy.deepcopy(second)
    bad_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    faults = (bad_answer, bad_scope, broad_live, bad_ttl, bad_peer,
              hidden_peer, no_observer, bad_digest, first)
    messages = ('client A answer differs', 'client ECS differs',
                'expired broad entry differs', 'live narrow TTL outside observed bound',
                'peer ECS query differs', 'peer count or row differs',
                'provenance or observer control', 'loaded assembly digest differs',
                'independent processes')
    for label, fault, message in zip(CONTROLS, faults, messages, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'expiry control failed for wrong reason: {error}')
        else:
            raise ValueError(f'expiry negative control accepted: {label}')


def validate_reference(report, inputs, input_bytes):
    provenance = report['provenance']
    validate_provenance(provenance, inputs, 'DnsServer UDP/Forwarder')
    require(provenance['peer_observer_control'] is True and
            provenance['max_source'] == 24 and
            provenance['forwarder_peer'] == '127.0.0.11:53011' and
            provenance['observation_ms'] == inputs['observation_ms'] == 50,
            'stored expiry overlap provenance differs')
    require(validate_trial(report['trial'], inputs, normalized=True) == report['comparison']
            and report['controls_rejected'] == list(CONTROLS)
            and report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'stored expiry overlap result, controls or input digest differs')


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
    (args.run / 'resolver-ecs-overlap-expiry-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"One natural ECS expiry schedule matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
