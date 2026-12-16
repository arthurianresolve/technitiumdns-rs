#!/usr/bin/env python3
"""Compare pinned forwarding ECS source cap, cold reply and warm cache scope."""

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
from policy_report_wire import record_sections


CONTROLS = (
    'changed client A answer',
    'changed warm ECS scope',
    'changed peer query ECS source',
    'removed peer observer control',
    'added hidden peer request',
    'changed loaded assembly digest',
    'reused process',
)


def packet(query, reply, inputs, ident, query_source, response_source, response_scope,
           *, peer=False):
    name = inputs['name']
    question = question_wire(name)
    client = ipaddress.ip_address(inputs['client_address'])
    address = ipaddress.ip_address(inputs['answer']).packed
    option = ecs_option(client, query_source, 0)
    expected_query = (struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + question
                      + struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, len(option)) + option)
    require(bytes.fromhex(query) == expected_query,
            'peer ECS query differs' if peer else 'client query differs')
    wire = bytes.fromhex(reply)
    require(len(wire) >= len(expected_query) and
            struct.unpack_from('!6H', wire) == (ident, 0x8180, 1, 1, 0, 1) and
            wire[12:12 + len(question)] == question,
            'peer response header differs' if peer else 'client response header differs')
    answers, authority, additional = record_sections(wire)
    require(len(answers) == 1 and not authority and len(additional) == 1 and
            answers[0].owner == name and answers[0].kind == 1 and
            answers[0].dns_class == 1 and answers[0].ttl == inputs['ttl'] and
            answers[0].data == address,
            'peer A answer differs' if peer else 'client A answer differs')
    opt = additional[0]
    response_option = ecs_option(client, response_source, response_scope)
    require(opt.owner == '' and opt.kind == 41 and opt.dns_class == inputs['udp_limit']
            and opt.ttl == 0 and opt.data == response_option,
            'peer ECS response differs' if peer else 'client ECS differs')
    return {'id': ident, 'answer': inputs['answer'], 'ttl': inputs['ttl'],
            'source': response_source, 'scope': response_scope}


def validate_trial(row, inputs, *, normalized=False):
    require(row['case'] == inputs['case'] == 'S05-ECS-001', 'ECS cap case differs')
    client_source = inputs['client_source']
    maximum = inputs['max_source']
    peer_scope = inputs['peer_scope']
    require((client_source, maximum, peer_scope) in ((25, 24, 32), (32, 32, 32)) and
            row['peer_requests'] == len(row['peers']) == 1,
            'ECS cap peer count or source profile differs')
    first = inputs['first_id']
    cold = packet(row['cold']['query_hex'], row['cold']['response_hex'], inputs,
                  first, client_source, maximum, peer_scope)
    warm = packet(row['warm']['query_hex'], row['warm']['response_hex'], inputs,
                  first + 1, client_source, client_source, maximum)
    peer_row, = row['peers']
    peer_query = bytes.fromhex(peer_row['query_hex'])
    peer_reply = bytes.fromhex(peer_row['response_hex'])
    require(len(peer_query) > 2 and len(peer_reply) > 2 and peer_query[:2] == peer_reply[:2],
            'ECS cap peer transaction ID differs')
    peer_id = struct.unpack_from('!H', peer_query)[0]
    if normalized:
        require(peer_id == 0, 'ECS cap peer ID normalization differs')
    packet(peer_row['query_hex'], peer_row['response_hex'], inputs,
           peer_id, maximum, maximum, peer_scope, peer=True)
    if normalized:
        require(peer_row['requester'] == '127.0.0.1:*', 'ECS cap normalized peer source differs')
    else:
        address, port = peer_row['requester'].rsplit(':', 1)
        require(address == '127.0.0.1' and port.isdecimal() and 1 <= int(port) <= 65535,
                'ECS cap peer source differs')
    require(row['cache'] == {'address': inputs['answer'], 'ttl': inputs['ttl'],
                             'source': client_source, 'scope': maximum},
            'ECS cap original cache state differs')
    return {'cold': cold, 'warm': warm,
            'outbound_source': maximum, 'peer_requests': 1,
            'cache': row['cache']}


def normalize(row):
    result = copy.deepcopy(row)
    peer, = result['peers']
    for field in ('query_hex', 'response_hex'):
        data = bytes.fromhex(peer[field])
        peer[field] = (b'\0\0' + data[2:]).hex()
    peer['requester'] = '127.0.0.1:*'
    return result


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int and
            left['process'] > 0 and right['process'] > 0 and left['process'] != right['process'],
            'ECS cap capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    for actual in (provenance, other):
        validate_provenance(actual, inputs, 'DnsServer UDP/Forwarder')
        require(actual['peer_observer_control'] is True and
                actual['max_source'] == inputs['max_source'] and
                actual['forwarder_peer'] == '127.0.0.11:53011' and
                actual['observation_ms'] == inputs['observation_ms'] == 50,
                'ECS cap provenance or observer control differs')
    require(provenance == other, 'ECS cap provenance differs')
    require(len(first_rows) == len(second_rows) == 1, 'ECS cap observation count differs')
    first_result = validate_trial(first_rows[0], inputs)
    require(validate_trial(second_rows[0], inputs) == first_result,
            'ECS cap second process result differs')
    normalized_first, normalized_second = normalize(first_rows[0]), normalize(second_rows[0])
    require(normalized_first == normalized_second, 'ECS cap independent packet observations differ')
    validate_trial(normalized_first, inputs, normalized=True)
    return {'provenance': provenance, 'trial': normalized_first,
            'comparison': first_result,
            'normalization': {'peer_dns_id': 'zero the first two bytes after checking equality',
                              'peer_udp_source_port': 'replace valid 127.0.0.1 port with *'}}


def negative_controls(first, second, inputs):
    bad_answer = copy.deepcopy(second)
    wire = bad_answer[1][0]['cold']['response_hex']
    answer = ipaddress.ip_address(inputs['answer']).packed.hex()
    require(wire.count(answer) == 1, 'ECS cap A control missing answer')
    bad_answer[1][0]['cold']['response_hex'] = wire.replace(answer, 'c0000262')
    bad_scope = copy.deepcopy(second)
    wire = bad_scope[1][0]['warm']['response_hex']
    client = ipaddress.ip_address(inputs['client_address'])
    option = ecs_option(client, inputs['client_source'], inputs['max_source']).hex()
    changed = ecs_option(client, inputs['client_source'],
                         31 if inputs['max_source'] == 32 else 32).hex()
    require(wire.count(option) == 1, 'ECS cap warm scope control missing option')
    bad_scope[1][0]['warm']['response_hex'] = wire.replace(option, changed)
    bad_peer = copy.deepcopy(second)
    wire = bad_peer[1][0]['peers'][0]['query_hex']
    option = ecs_option(client, inputs['max_source'], 0).hex()
    changed = ecs_option(client, inputs['client_source'] if inputs['max_source'] == 24 else 31, 0).hex()
    require(wire.count(option) == 1, 'ECS cap peer source control missing option')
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
            require(message in str(error), f'ECS cap control failed for wrong reason: {error}')
        else:
            raise ValueError(f'ECS cap negative control accepted: {label}')


def validate_reference(report, inputs, input_bytes):
    provenance = report['provenance']
    validate_provenance(provenance, inputs, 'DnsServer UDP/Forwarder')
    require(provenance['peer_observer_control'] is True and
            provenance['max_source'] == inputs['max_source'] and
            provenance['forwarder_peer'] == '127.0.0.11:53011' and
            provenance['observation_ms'] == inputs['observation_ms'] == 50,
            'stored ECS cap provenance differs')
    require(validate_trial(report['trial'], inputs, normalized=True) == report['comparison'] and
            report['controls_rejected'] == list(CONTROLS) and
            report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'stored ECS cap result, controls or input digest differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f'reference-{capture}.jsonl') for capture in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    result = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = list(CONTROLS)
    name = args.inputs.stem.removesuffix('-inputs') + '-comparison.json'
    (args.run / name).write_text(json.dumps(result, indent=2) + '\n')
    print(f"One ECS source-cap trial matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f"{len(CONTROLS)} negative controls rejected")


if __name__ == '__main__':
    main()
