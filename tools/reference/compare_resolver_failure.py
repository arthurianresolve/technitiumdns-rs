#!/usr/bin/env python3
"""Compare independent pinned cold-failure observations and reject controls."""

import argparse
import copy
import hashlib
import json
from pathlib import Path

from compare_policy_lists import read_capture, require
from compare_resolver_stale import packets


CONTROLS = (
    'wire RCODE changed',
    'post-expiry peer packet removed',
    'cached failure state changed',
    'upstream port changed',
    'loaded assembly digest changed',
    'reference process reused',
)


def normalize(capture, inputs):
    header, rows = capture
    require(len(rows) == 1, 'missing cold-failure trial')
    require(header['culture'] == 'en-US'
            and header['quiet_window_ms'] == inputs['quiet_window_ms']
            and type(header['upstream_port']) is int
            and 0 < header['upstream_port'] <= 65535,
            'cold-failure provenance changed')
    row = rows[0]
    spec = inputs['scenarios']
    require(len(spec) == 1 and spec[0] == {
        'case': 'S05-FAILURE-001', 'name': 'cold_servfail',
        'prime': 'none', 'refresh': 'servfail', 'release': 'on_request',
    } and (row['case'], row['scenario']) == ('S05-FAILURE-001', 'cold_servfail'),
            'cold-failure input or trial changed')
    require(row['prime'] is row['primed'] is row['expired'] is row['before'] is None
            and row['reply_before_release'] is False
            and row['next_peer_queries'] == 0,
            'cold-failure phase or warm peer observation changed')
    require(row['published'] == {'rcode': 2, 'records': [], 'ede': [22, 13]},
            'published cached failure changed')
    require(len(row['peer']) == 2, 'cold-failure peer packet count changed')
    peer = []
    for exchange in row['peer']:
        require(exchange['source'] == '127.0.0.1', 'cold-failure peer source changed')
        peer.append(packets(exchange, None, inputs))
    require(peer == [
        {'rcode': 2, 'records': [], 'ede': []},
        {'rcode': 0, 'records': [
            {'type': 1, 'ttl': inputs['refresh_ttl'],
             'address': inputs['new_address'], 'serial': None}
        ], 'ede': []},
    ], 'cold-failure controlled peer responses changed')
    replies = {}
    for offset, phase in enumerate(('first', 'next', 'after_expiry')):
        exchange = row[phase]
        require(type(exchange['elapsed_ms']) is int
                and 0 <= exchange['elapsed_ms'] < inputs['client_timeout_ms'],
                f'{phase} elapsed time outside the client budget')
        replies[phase] = packets(exchange, inputs['first_id'] + offset, inputs)
    expected_error = [
        {'code': 22, 'text': f"127.0.0.1:{header['upstream_port']} returned "
                            f"RCODE=ServerFailure for {inputs['name']}. A IN"},
        {'code': 13, 'text': f"{inputs['name']}. A IN"},
    ]
    for phase in ('first', 'next'):
        require(replies[phase] == {'id': inputs['first_id'] + (phase == 'next'),
                                  'rcode': 2, 'records': [], 'ede': expected_error},
                f'{phase} cold-failure reply changed')
        replies[phase]['ede'][0]['text'] = '127.0.0.1:<peer-port> returned RCODE=ServerFailure for ' \
                                           f"{inputs['name']}. A IN"
    require(replies['after_expiry'] == {
        'id': inputs['first_id'] + 2, 'rcode': 0,
        'records': [{'type': 1, 'ttl': inputs['refresh_ttl'],
                     'address': inputs['new_address'], 'serial': None}],
        'ede': [],
    }, 'post-expiry positive reply changed')
    provenance = {key: value for key, value in header.items()
                  if key not in ('process', 'upstream_port')}
    return provenance, {'scenario': row['scenario'], 'replies': replies, 'peer': peer,
                        'published': row['published'], 'next_peer_queries': 0}


def compare(first, second, inputs):
    require(type(first[0]['process']) is int and first[0]['process'] > 0
            and type(second[0]['process']) is int and second[0]['process'] > 0
            and first[0]['process'] != second[0]['process'],
            'reference process reused')
    left = normalize(first, inputs)
    right = normalize(second, inputs)
    require(left == right, 'independent cold-failure runs differ')
    return {'provenance': left[0], 'trial': left[1]}


def validate_report(report, inputs):
    failure = {'rcode': 2, 'records': [], 'ede': [
        {'code': 22, 'text': '127.0.0.1:<peer-port> returned RCODE=ServerFailure for '
                             f"{inputs['name']}. A IN"},
        {'code': 13, 'text': f"{inputs['name']}. A IN"},
    ]}
    positive = {'rcode': 0, 'records': [
        {'type': 1, 'ttl': inputs['refresh_ttl'],
         'address': inputs['new_address'], 'serial': None}
    ], 'ede': []}
    expected = {
        'scenario': 'cold_servfail',
        'replies': {
            'first': {'id': inputs['first_id'], **failure},
            'next': {'id': inputs['first_id'] + 1, **failure},
            'after_expiry': {'id': inputs['first_id'] + 2, **positive},
        },
        'peer': [
            {'rcode': 2, 'records': [], 'ede': []}, positive,
        ],
        'published': {'rcode': 2, 'records': [], 'ede': [22, 13]},
        'next_peer_queries': 0,
    }
    require(report['trial'] == expected and report['controls_rejected'] == list(CONTROLS),
            'normalized cold-failure report changed')


def negative_controls(first, second, inputs):
    wire = copy.deepcopy(second)
    reply = wire[1][0]['first']
    data = bytearray.fromhex(reply['response_hex'])
    data[3] ^= 1
    reply['response_hex'] = data.hex()
    removed_peer = copy.deepcopy(second)
    removed_peer[1][0]['peer'].pop()
    wrong_cache = copy.deepcopy(second)
    wrong_cache[1][0]['published']['ede'].pop()
    wrong_port = copy.deepcopy(second)
    wrong_port[0]['upstream_port'] += 1
    wrong_digest = copy.deepcopy(second)
    wrong_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    faults = (
        (wire, 'first cold-failure reply'),
        (removed_peer, 'peer packet count'),
        (wrong_cache, 'published cached failure'),
        (wrong_port, 'first cold-failure reply'),
        (wrong_digest, 'independent cold-failure runs differ'),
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
    (args.run / 'resolver-failure-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"Cold failure matched in processes {first[0]['process']} and {second[0]['process']}; "
          f'{len(CONTROLS)} controls rejected')


if __name__ == '__main__':
    main()
