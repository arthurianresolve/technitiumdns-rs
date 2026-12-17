#!/usr/bin/env python3
"""Compare independent pinned cold-timeout observations and reject controls."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_stale import packets


CONTROLS = (
    'wire RCODE changed',
    'plain retry removed',
    'retry EDNS changed',
    'warm peer packet added',
    'recovery answer changed',
    'loaded assembly digest changed',
    'reference process reused',
)


def peer_query(row, inputs, edns):
    require(row['source'] == '127.0.0.1'
            and type(row['source_port']) is int
            and 0 < row['source_port'] <= 65535,
            'timeout peer source changed')
    wire = bytes.fromhex(row['query_hex'])
    require(len(wire) >= 12, 'short timeout peer query')
    ident = struct.unpack_from('!H', wire)[0]
    question = b''.join(bytes([len(label)]) + label.encode('ascii')
                        for label in inputs['name'].split('.'))
    question += b'\x00' + struct.pack('!HH', 1, 1)
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, 0) if edns else b''
    require(wire == struct.pack('!6H', ident, 0x0100, 1, 0, 0, int(edns)) + question + opt,
            'timeout peer query or retry EDNS changed')
    return ident


def normalize(capture, inputs):
    header, rows = capture
    require(len(rows) == 1 and rows[0]['case'] == inputs['case'],
            'missing cold-timeout trial')
    require(header['culture'] == 'en-US'
            and header['quiet_window_ms'] == inputs['quiet_window_ms']
            and header['client_timeout_ms'] == inputs['client_timeout_ms']
            and header['forwarder_timeout_ms'] == inputs['forwarder_timeout_ms']
            and header['forwarder_retries'] == inputs['forwarder_retries']
            and type(header['upstream_port']) is int
            and 0 < header['upstream_port'] <= 65535,
            'cold-timeout provenance changed')
    row = rows[0]
    require(len(row['first_peer']) == 2, 'cold timeout lost its plain retry')
    require(row['warm_peer'] == [] and row['late_peer'] == [],
            'cold timeout gained a warm or late peer packet')
    first_id = peer_query(row['first_peer'][0], inputs, True)
    second_id = peer_query(row['first_peer'][1], inputs, False)
    require(first_id == second_id, 'cold timeout retry changed DNS ID')
    peer_query(row['recovery_peer'], inputs, True)
    require(row['published'] == {'rcode': 2, 'records': [], 'ede': [22, 13]},
            'cold timeout cached state changed')
    replies = {}
    for offset, phase in enumerate(('first', 'next', 'after_expiry')):
        exchange = row[phase]
        elapsed = exchange['elapsed_ms']
        require(type(elapsed) is int and 0 <= elapsed < inputs['client_timeout_ms'],
                f'{phase} elapsed time exceeded client budget')
        replies[phase] = packets(exchange, inputs['first_id'] + offset, inputs)
    require(replies['first'] == {
        'id': inputs['first_id'], 'rcode': 2, 'records': [], 'ede': [
            {'code': 22, 'text': f"Request timed out for {inputs['name']}. A IN"},
            {'code': 13, 'text': f"{inputs['name']}. A IN"},
        ],
    } and replies['next'] == {'id': inputs['first_id'] + 1,
                             **{key: value for key, value in replies['first'].items() if key != 'id'}},
            'cold or warm timeout reply changed')
    require(inputs['forwarder_timeout_ms'] <= row['first']['elapsed_ms']
            and row['next']['elapsed_ms'] < inputs['forwarder_timeout_ms'],
            'cold timeout or warm-cache timing changed')
    require(replies['after_expiry'] == {
        'id': inputs['first_id'] + 2, 'rcode': 0,
        'records': [{'type': 1, 'ttl': inputs['refresh_ttl'],
                     'address': inputs['new_address'], 'serial': None}],
        'ede': [],
    }, 'post-expiry recovery reply changed')
    provenance = {key: value for key, value in header.items()
                  if key not in ('process', 'upstream_port')}
    return provenance, {
        'replies': replies, 'published': row['published'],
        'first_peer': [{'edns': True}, {'edns': False}],
        'warm_peer_queries': 0, 'late_peer_queries': 0,
        'recovery_peer': {'edns': True},
    }


def compare(first, second, inputs):
    require(type(first[0]['process']) is int and first[0]['process'] > 0
            and type(second[0]['process']) is int and second[0]['process'] > 0
            and first[0]['process'] != second[0]['process'],
            'reference process reused')
    left = normalize(first, inputs)
    right = normalize(second, inputs)
    require(left == right, 'independent cold-timeout runs differ')
    return {'provenance': left[0], 'trial': left[1]}


def validate_report(report, inputs):
    failure = {'rcode': 2, 'records': [], 'ede': [
        {'code': 22, 'text': f"Request timed out for {inputs['name']}. A IN"},
        {'code': 13, 'text': f"{inputs['name']}. A IN"},
    ]}
    positive = {'rcode': 0, 'records': [
        {'type': 1, 'ttl': inputs['refresh_ttl'],
         'address': inputs['new_address'], 'serial': None}
    ], 'ede': []}
    expected = {
        'replies': {
            'first': {'id': inputs['first_id'], **failure},
            'next': {'id': inputs['first_id'] + 1, **failure},
            'after_expiry': {'id': inputs['first_id'] + 2, **positive},
        },
        'published': {'rcode': 2, 'records': [], 'ede': [22, 13]},
        'first_peer': [{'edns': True}, {'edns': False}],
        'warm_peer_queries': 0, 'late_peer_queries': 0,
        'recovery_peer': {'edns': True},
    }
    require(report['trial'] == expected
            and report['controls_rejected'] == list(CONTROLS),
            'normalized cold-timeout report changed')


def negative_controls(first, second, inputs):
    changed_rcode = copy.deepcopy(second)
    wire = bytearray.fromhex(changed_rcode[1][0]['first']['response_hex'])
    wire[3] ^= 1
    changed_rcode[1][0]['first']['response_hex'] = wire.hex()
    missing_retry = copy.deepcopy(second)
    missing_retry[1][0]['first_peer'].pop()
    wrong_retry = copy.deepcopy(second)
    wrong_retry[1][0]['first_peer'][1]['query_hex'] = wrong_retry[1][0]['first_peer'][0]['query_hex']
    warm_peer = copy.deepcopy(second)
    warm_peer[1][0]['warm_peer'].append(warm_peer[1][0]['first_peer'][0])
    changed_answer = copy.deepcopy(second)
    wire = bytearray.fromhex(changed_answer[1][0]['after_expiry']['response_hex'])
    wire[-12] ^= 1
    changed_answer[1][0]['after_expiry']['response_hex'] = wire.hex()
    changed_digest = copy.deepcopy(second)
    changed_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    faults = (
        (changed_rcode, 'cold or warm timeout reply'),
        (missing_retry, 'plain retry'),
        (wrong_retry, 'retry EDNS'),
        (warm_peer, 'warm or late peer packet'),
        (changed_answer, 'post-expiry recovery reply'),
        (changed_digest, 'independent cold-timeout runs differ'),
        (first, 'reference process reused'),
    )
    for label, (bad, expected) in zip(CONTROLS, faults, strict=True):
        try:
            compare(first, bad, inputs)
        except ValueError as error:
            require(expected in str(error), f'wrong rejection for {label}: {error}')
        else:
            raise ValueError(f'negative control accepted: {label}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    first, second = [read_capture(args.run / f'reference-{tag}.jsonl') for tag in ('a', 'b')]
    result = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = list(CONTROLS)
    validate_report(result, inputs)
    (args.run / 'resolver-timeout-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"Cold timeout matched in processes {first[0]['process']} and {second[0]['process']}; "
          f'{len(CONTROLS)} controls rejected')


if __name__ == '__main__':
    main()
