#!/usr/bin/env python3
"""Compare stale ECS selection for an IPv6 socket outside an expired /64."""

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


INPUT = {
    'case': 'S05-ECS-001',
    'variant': 'expired-lower-scope-upper-socket-client-ipv6',
    'name': 'ecs-v6-stale-covering.lab.example.com',
    'ttl': 120, 'udp_limit': 1232, 'max_source': 64, 'first_id': 29800,
    'observation_ms': 50, 'wait_before_lookup_ms': 1500,
    'stale_refresh': True, 'refresh_wait_ms': 100,
    'client_timeout_ms': 3000, 'forwarder_timeout_ms': 2000,
    'stale_window': 20, 'stale_answer_ttl': 30, 'expiry_reset_ttl': 10,
    'steps': [
        {'id': 'prime-lower-half', 'client_bind': '2001:db8:1:100::8',
         'address': '2001:db8:1:100::', 'source': 64,
         'peer_answer': '192.0.2.25', 'peer_scope': 64,
         'peer_ttl': 1, 'require_peer': True},
        {'id': 'lookup-upper-half-after-expiry',
         'client_bind': '2001:db8:1:180::8',
         'address': '2001:db8:1:100::', 'source': 56,
         'peer_answer': '192.0.2.99', 'peer_scope': 0,
         'peer_ttl': 90, 'peer_delay_ms': 850, 'require_peer': False},
    ],
}
CONTROLS = [
    'changed client answer', 'changed public ECS scope',
    'answered before held peer', 'removed peer request',
    'changed pre-lookup expiry', 'changed retained stale state',
    'changed socket source', 'removed peer observer control',
    'changed loaded assembly digest', 'reused process',
]
NARROW = {'scope': '2001:db8:1:100::/64', 'address': '192.0.2.25',
          'ttl': 30, 'original_ttl': 1, 'stale': True, 'expired': True}
GLOBAL = {'scope': '::/0', 'address': '192.0.2.99',
          'ttl': 90, 'original_ttl': 90, 'stale': False, 'expired': False}


def source(value, address, normalized):
    host, sep, port = value.rpartition(':')
    require(sep and host == f'[{address}]' and
            (port == '*' if normalized else port.isdecimal() and
             1 <= int(port) <= 65535), 'IPv6 stale socket source differs')


def validate_trial(trial, inputs, *, normalized=False):
    require(inputs == INPUT and set(trial) == {
        'case', 'rows', 'retained', 'wait_before_lookup_ms'
    } and trial['case'] == inputs['case'] and
            trial['wait_before_lookup_ms'] == 1500 and len(trial['rows']) == 2,
            'IPv6 stale schedule differs')
    require(trial['retained'] == [
        {'scope': NARROW['scope'], 'address': NARROW['address'],
         'ttl': 30, 'expired': True}
    ], 'IPv6 stale pre-lookup expiry differs')
    require(trial['rows'][0]['retained_after'] == [
        {**NARROW, 'ttl': 1, 'stale': False, 'expired': False}
    ] and trial['rows'][1]['retained_after'] == [NARROW, GLOBAL],
            'IPv6 stale retained state differs')
    projections = []
    for index, (step, row) in enumerate(zip(
            inputs['steps'], trial['rows'], strict=True)):
        expected_fields = {'id', 'query_hex', 'response_hex',
                           'peer_requests', 'peer', 'retained_after'}
        if index:
            expected_fields |= {'client_before_peer_reply', 'client_source'}
        require(set(row) == expected_fields and row['id'] == step['id'],
                'IPv6 stale step fields differ')
        require(row['peer_requests'] == 1 and row['peer'] is not None,
                'IPv6 stale peer count differs')
        if index:
            require(row['client_before_peer_reply'] is False,
                    'IPv6 stale client answered before held peer')
            source(row['client_source'], step['client_bind'], normalized)
        profile = {'name': inputs['name'], 'client_address': step['address'],
                   'answer': step['peer_answer'], 'ttl': step['peer_ttl'],
                   'udp_limit': inputs['udp_limit']}
        client = packet(row['query_hex'], row['response_hex'], profile,
                        inputs['first_id'] + index, step['source'],
                        step['source'], step['peer_scope'])
        peer = row['peer']
        query = bytes.fromhex(peer['query_hex'])
        reply = bytes.fromhex(peer['response_hex'])
        require(len(query) >= 2 and reply[:2] == query[:2],
                'IPv6 stale peer DNS ID differs')
        peer_id, = struct.unpack_from('!H', query)
        if normalized:
            require(peer_id == 0 and peer['requester'] == '127.0.0.1:*',
                    'IPv6 stale normalized peer source differs')
        else:
            host, sep, port = peer['requester'].rpartition(':')
            require(sep and host == '127.0.0.1' and port.isdecimal() and
                    1 <= int(port) <= 65535,
                    'IPv6 stale peer source differs')
        packet(peer['query_hex'], peer['response_hex'], profile,
               peer_id, step['source'], step['source'], step['peer_scope'],
               peer=True)
        projections.append(client)
    return {'responses': projections, 'peer_requests': [1, 1],
            'client_before_held_peer_reply': False,
            'retained_before_lookup': trial['retained'],
            'retained_after_lookup': trial['rows'][1]['retained_after']}


def normalize(trial):
    result = copy.deepcopy(trial)
    for row in result['rows']:
        if 'client_source' in row:
            row['client_source'] = row['client_source'].rpartition(':')[0] + ':*'
        peer = row['peer']
        if peer is not None:
            for field in ('query_hex', 'response_hex'):
                peer[field] = '0000' + peer[field][4:]
            peer['requester'] = '127.0.0.1:*'
    return result


def compare(first, second, inputs):
    require(inputs == INPUT, 'IPv6 stale input membership differs')
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int
            and left['process'] > 0 and right['process'] > 0
            and left['process'] != right['process'],
            'IPv6 stale capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    for header in (provenance, other):
        validate_provenance(header, inputs, 'DnsServer UDP/Forwarder')
        require(header['peer_observer_control'] is True and
                header['max_source'] == 64 and
                header['forwarder_peer'] == '127.0.0.11:53011' and
                header['observation_ms'] == 50,
                'IPv6 stale provenance or observer control differs')
    require(provenance == other, 'IPv6 stale provenance differs')
    require(len(first_rows) == len(second_rows) == 1,
            'IPv6 stale trial count differs')
    projection = validate_trial(first_rows[0], inputs)
    require(validate_trial(second_rows[0], inputs) == projection,
            'IPv6 stale independent outcomes differ')
    trial = normalize(first_rows[0])
    require(trial == normalize(second_rows[0]),
            'IPv6 stale independent packets differ')
    validate_trial(trial, inputs, normalized=True)
    return {'provenance': provenance, 'trial': trial,
            'comparison': projection,
            'normalization': {
                'peer_dns_id': 'zero after checking query-response equality',
                'peer_udp_source_port': 'valid 127.0.0.1 port replaced with *',
                'client_udp_source_port': 'valid bound-address port replaced with *',
            }}


def negative_controls(first, second, inputs):
    def clone():
        return copy.deepcopy(second)

    bad_answer = clone()
    wire = bad_answer[1][0]['rows'][1]['response_hex']
    old = ipaddress.ip_address('192.0.2.99').packed.hex()
    require(wire.count(old) == 1, 'IPv6 stale answer control missing A')
    bad_answer[1][0]['rows'][1]['response_hex'] = wire.replace(
        old, ipaddress.ip_address('192.0.2.25').packed.hex())
    bad_scope = clone()
    wire = bad_scope[1][0]['rows'][1]['response_hex']
    old = ecs_option(ipaddress.ip_address('2001:db8:1:100::'), 56, 0).hex()
    require(wire.count(old) == 1, 'IPv6 stale scope control missing ECS')
    bad_scope[1][0]['rows'][1]['response_hex'] = wire.replace(
        old, ecs_option(ipaddress.ip_address('2001:db8:1:100::'), 56, 64).hex())
    early = clone()
    early[1][0]['rows'][1]['client_before_peer_reply'] = True
    no_peer = clone()
    no_peer[1][0]['rows'][1]['peer_requests'] = 0
    live = clone()
    live[1][0]['retained'][0]['expired'] = False
    bad_state = clone()
    bad_state[1][0]['rows'][1]['retained_after'][0]['stale'] = False
    bad_source = clone()
    bad_source[1][0]['rows'][1]['client_source'] = '[2001:db8:1:100::8]:1234'
    no_observer = clone()
    no_observer[0]['peer_observer_control'] = False
    bad_digest = clone()
    bad_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    faults = (bad_answer, bad_scope, early, no_peer, live, bad_state,
              bad_source, no_observer, bad_digest, first)
    messages = ('client A answer differs', 'client ECS differs',
                'answered before held peer', 'peer count differs',
                'pre-lookup expiry differs', 'retained state differs',
                'socket source differs', 'provenance or observer control',
                'loaded assembly digest differs', 'independent processes')
    for label, fault, message in zip(CONTROLS, faults, messages, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error),
                    f'IPv6 stale control failed for wrong reason: {label}: {error}')
        else:
            raise ValueError(f'IPv6 stale negative control accepted: {label}')


def validate_reference(report, inputs, input_bytes):
    require(inputs == INPUT and
            report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest()
            and report['controls_rejected'] == CONTROLS,
            'stored IPv6 stale input or controls differ')
    header = report['provenance']
    validate_provenance(header, inputs, 'DnsServer UDP/Forwarder')
    require(header['peer_observer_control'] is True and
            header['max_source'] == 64 and
            header['forwarder_peer'] == '127.0.0.11:53011' and
            header['observation_ms'] == 50 and
            validate_trial(report['trial'], inputs, normalized=True) ==
            report['comparison'], 'stored IPv6 stale report differs')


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
    result['controls_rejected'] = CONTROLS
    fixture = args.inputs.stem.removesuffix('-inputs')
    (args.run / f'{fixture}-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"One IPv6 stale ECS schedule matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
