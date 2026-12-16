#!/usr/bin/env python3
"""Verify original resolver work survives the last TCP client's disconnect."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_sharing import packet, question


CONTROLS = (
    'changed the disconnected TCP request',
    'moved the worker observation before the client timeout',
    'removed the surviving worker observation',
    'changed the warm answer after worker completion',
    'reused process',
)
SHARED_CONTROLS = (
    CONTROLS[0], 'removed the surviving caller observation',
    CONTROLS[2], 'changed the surviving caller answer', CONTROLS[3],
    'reused process',
)


def tcp_query(data, inputs):
    framed = bytes.fromhex(data)
    require(len(framed) >= 14 and struct.unpack_from('!H', framed)[0] == len(framed) - 2,
            'disconnected TCP framing differs')
    suffix = question(inputs)
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, 0)
    expected = struct.pack('!6H', inputs['first_id'], 0x0100, 1, 0, 0, 1) + suffix + opt
    require(framed[2:] == expected, 'disconnected TCP request differs')
    return {'id': inputs['first_id'], 'framed_bytes': len(framed)}


def validate_trial(row, inputs):
    if inputs.get('shared'):
        expected = {
            'case': 'S05-SHARING-002',
            'tcp_query': {'id': inputs['first_id'], 'framed_bytes': 2 + 12 + len(question(inputs)) + 11},
            'disconnected_before_release': True,
            'survivor_pending_after_disconnect': True,
            'worker_pending_after_disconnect': True,
            'worker_released_after_reply': True,
            'peer': {'source': '127.0.0.1', 'rcode': 0, 'answer': inputs['address'],
                     'ttl': inputs['ttl'], 'ede': []},
            'peer_requests_before_release': 1,
            'peer_requests_after_release': 0,
            'survivor': {'id': inputs['first_id'] + 1, 'rcode': 0,
                         'answer': inputs['address'], 'ttl': inputs['ttl'], 'ede': []},
            'warm': {'id': inputs['first_id'] + 2, 'rcode': 0,
                     'answer': inputs['address'], 'ttl': inputs['ttl'], 'ede': []},
        }
        require(inputs['case'] == expected['case'] and
                json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True),
                'shared-disconnect result, peer count or worker state differs')
        return
    expected = {
        'case': 'S05-SHARING-002',
        'tcp_query': {'id': inputs['first_id'], 'framed_bytes': 2 + 12 + len(question(inputs)) + 11},
        'disconnected_before_release': True,
        'worker_observed_after_client_timeout': True,
        'worker_pending_after_disconnect': True,
        'worker_released_after_reply': True,
        'peer': {'source': '127.0.0.1', 'rcode': 0, 'answer': inputs['address'],
                 'ttl': inputs['ttl'], 'ede': []},
        'peer_requests_before_release': 1,
        'peer_requests_after_release': 0,
        'warm': {'id': inputs['first_id'] + 1, 'rcode': 0, 'answer': inputs['address'],
                 'ttl': inputs['ttl'], 'ede': []},
    }
    require(inputs['case'] == expected['case'] and
            json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True),
            'disconnected-work result, peer count or worker state differs')


def normalize(raw, inputs):
    require(len(raw) == 1, 'missing or unexpected disconnected-work observation')
    record, = raw
    if inputs.get('shared'):
        elapsed = record['survivor_elapsed_ms']
        require(type(elapsed) is int and 0 <= elapsed < inputs['client_timeout_ms'],
                'shared-disconnect surviving caller deadline differs')
        row = {key: value for key, value in record.items()
               if key not in ('tcp_query_hex', 'peer', 'survivor', 'warm', 'survivor_elapsed_ms')}
        row['tcp_query'] = tcp_query(record['tcp_query_hex'], inputs)
        row['peer'] = {'source': record['peer']['source'], **packet(record['peer'], inputs, None, 0)}
        row['survivor'] = packet(record['survivor'], inputs, inputs['first_id'] + 1, 0)
        row['warm'] = packet(record['warm'], inputs, inputs['first_id'] + 2, 0)
        validate_trial(row, inputs)
        return row
    elapsed = record['worker_observed_after_ms']
    require(type(elapsed) is int and inputs['disconnect_wait_ms'] > inputs['client_timeout_ms']
            and inputs['client_timeout_ms'] <= elapsed < inputs['client_timeout_ms'] + 2000,
            'disconnected-work worker observation preceded the client timeout')
    row = {key: value for key, value in record.items()
           if key not in ('tcp_query_hex', 'peer', 'warm', 'worker_observed_after_ms')}
    row['worker_observed_after_client_timeout'] = True
    row['tcp_query'] = tcp_query(record['tcp_query_hex'], inputs)
    row['peer'] = {'source': record['peer']['source'], **packet(record['peer'], inputs, None, 0)}
    row['warm'] = packet(record['warm'], inputs, inputs['first_id'] + 1, 0)
    validate_trial(row, inputs)
    return row


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int
            and left['process'] > 0 and right['process'] > 0 and left['process'] != right['process'],
            'capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    require(provenance == {key: value for key, value in right.items() if key != 'process'}
            and provenance['culture'] == 'en-US'
            and provenance.get('first_transport', 'tcp') == inputs.get('first_transport', 'tcp')
            and provenance['observation_ms'] == inputs['observation_ms'],
            'disconnected-work provenance drift')
    first_row = normalize(first_rows, inputs)
    require(first_row == normalize(second_rows, inputs), 'disconnected-work independent observations differ')
    return {'provenance': provenance, 'trials': [first_row]}


def negative_controls(first, second, inputs):
    if inputs.get('shared'):
        bad_tcp = copy.deepcopy(second)
        wire = bytearray.fromhex(bad_tcp[1][0]['tcp_query_hex'])
        wire[3] ^= 1
        bad_tcp[1][0]['tcp_query_hex'] = wire.hex()
        no_survivor = copy.deepcopy(second)
        no_survivor[1][0]['survivor_pending_after_disconnect'] = False
        no_worker = copy.deepcopy(second)
        no_worker[1][0]['worker_pending_after_disconnect'] = False
        bad_survivor = copy.deepcopy(second)
        reply = bad_survivor[1][0]['survivor']
        wire = bytearray.fromhex(reply['response_hex'])
        address = ipaddress.IPv4Address(inputs['address']).packed
        require(wire.count(address) == 1, 'control could not locate surviving A address')
        reply['response_hex'] = wire.replace(address, bytes((192, 0, 2, 84))).hex()
        bad_warm = copy.deepcopy(second)
        reply = bad_warm[1][0]['warm']
        wire = bytearray.fromhex(reply['response_hex'])
        require(wire.count(address) == 1, 'control could not locate warm A address')
        reply['response_hex'] = wire.replace(address, bytes((192, 0, 2, 84))).hex()
        faults = (bad_tcp, no_survivor, no_worker, bad_survivor, bad_warm, first)
        messages = ('disconnected TCP request differs', 'worker state differs',
                    'worker state differs', 'surviving caller answer differs',
                    'surviving caller answer differs', 'independent processes')
        for label, fault, message in zip(SHARED_CONTROLS, faults, messages, strict=True):
            try:
                compare(first, fault, inputs)
            except ValueError as error:
                require(message in str(error), f'control failed for the wrong reason: {error}')
            else:
                raise ValueError(f'negative control accepted: {label}')
        return
    bad_tcp = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_tcp[1][0]['tcp_query_hex'])
    wire[3] ^= 1
    bad_tcp[1][0]['tcp_query_hex'] = wire.hex()
    early_observation = copy.deepcopy(second)
    early_observation[1][0]['worker_observed_after_ms'] = inputs['client_timeout_ms'] - 1
    no_worker = copy.deepcopy(second)
    no_worker[1][0]['worker_pending_after_disconnect'] = False
    bad_warm = copy.deepcopy(second)
    reply = bad_warm[1][0]['warm']
    wire = bytearray.fromhex(reply['response_hex'])
    address = bytes((192, 0, 2, 2))
    require(wire.count(address) == 1, 'control could not locate the warm A address')
    reply['response_hex'] = wire.replace(address, bytes((192, 0, 2, 3))).hex()
    for label, fault, message in zip(CONTROLS, (bad_tcp, early_observation, no_worker, bad_warm, first),
            ('disconnected TCP request differs', 'preceded the client timeout', 'worker state differs',
             'surviving caller answer differs', 'independent processes'), strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'negative control accepted: {label}')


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
    controls = SHARED_CONTROLS if inputs.get('shared') else CONTROLS
    result['controls_rejected'] = list(controls)
    output = ('resolver-shared-disconnect-dot' if inputs.get('first_transport') == 'dot' else
              'resolver-shared-disconnect' if inputs.get('shared') else 'resolver-disconnect')
    (args.run / f'{output}-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"One disconnect trial matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(controls)} negative controls rejected')


if __name__ == '__main__':
    main()
