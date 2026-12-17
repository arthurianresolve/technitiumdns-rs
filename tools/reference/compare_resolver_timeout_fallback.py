#!/usr/bin/env python3
"""Freeze the original EDNS-timeout, plain-retry recovery observation."""

import argparse
import copy
import hashlib
import json
from pathlib import Path

from compare_policy_lists import read_capture, require
from compare_resolver_stale import packets
from compare_resolver_timeout import peer_query


CONTROLS = (
    'cold answer RCODE changed',
    'plain retry removed',
    'plain retry gained EDNS',
    'published answer changed',
    'warm peer packet added',
    'loaded assembly digest changed',
    'reference process reused',
)


def positive(ident, inputs):
    return {
        'id': ident, 'rcode': 0,
        'records': [{'type': 1, 'ttl': inputs['refresh_ttl'],
                     'address': inputs['new_address'], 'serial': None}],
        'ede': [],
    }


def normalize(capture, inputs):
    header, rows = capture
    require(len(rows) == 1 and rows[0]['case'] == inputs['case'],
            'missing EDNS fallback trial')
    require(set(header) == {'process', 'runtime', 'culture', 'assemblies',
                            'upstream_port', 'quiet_window_ms', 'client_timeout_ms',
                            'forwarder_timeout_ms', 'forwarder_retries', 'fallback'}
            and header['fallback'] is True
            and header['culture'] == 'en-US'
            and header['quiet_window_ms'] == inputs['quiet_window_ms']
            and header['client_timeout_ms'] == inputs['client_timeout_ms']
            and header['forwarder_timeout_ms'] == inputs['forwarder_timeout_ms']
            and header['forwarder_retries'] == inputs['forwarder_retries']
            and type(header['upstream_port']) is int
            and 0 < header['upstream_port'] <= 65535,
            'EDNS fallback provenance changed')
    row = rows[0]
    require(set(row) == {'case', 'first', 'published', 'next', 'first_peer', 'warm_peer'},
            'EDNS fallback observation fields changed')
    require(len(row['first_peer']) == 2, 'plain retry removed')
    first_id = peer_query(row['first_peer'][0], inputs, True)
    second_id = peer_query(row['first_peer'][1], inputs, False)
    require(first_id == second_id, 'plain retry DNS ID changed')
    require(row['warm_peer'] == [], 'warm peer packet added')
    require(row['published'] == {'rcode': 0, 'records': [
        {'type': 1, 'ttl': inputs['refresh_ttl']}], 'ede': []},
        'published answer changed')
    replies = {}
    for offset, phase in enumerate(('first', 'next')):
        exchange = row[phase]
        require(type(exchange['elapsed_ms']) is int
                and 0 <= exchange['elapsed_ms'] < inputs['client_timeout_ms'],
                f'{phase} elapsed time exceeded client budget')
        replies[phase] = packets(exchange, inputs['first_id'] + offset, inputs)
        require(replies[phase] == positive(inputs['first_id'] + offset, inputs),
                f'{phase} answer changed')
    require(inputs['forwarder_timeout_ms'] <= row['first']['elapsed_ms']
            and row['next']['elapsed_ms'] < inputs['forwarder_timeout_ms'],
            'EDNS fallback or warm cache timing changed')
    provenance = {key: value for key, value in header.items()
                  if key not in ('process', 'upstream_port')}
    return provenance, {
        'replies': replies, 'published': row['published'],
        'first_peer': [{'edns': True}, {'edns': False}],
        'warm_peer_queries': 0,
    }


def compare(first, second, inputs):
    require(type(first[0]['process']) is int and first[0]['process'] > 0
            and type(second[0]['process']) is int and second[0]['process'] > 0
            and first[0]['process'] != second[0]['process'],
            'reference process reused')
    left = normalize(first, inputs)
    right = normalize(second, inputs)
    require(left == right, 'independent EDNS fallback runs differ')
    return {'provenance': left[0], 'trial': left[1]}


def validate_report(report, inputs):
    expected = {
        'replies': {'first': positive(inputs['first_id'], inputs),
                    'next': positive(inputs['first_id'] + 1, inputs)},
        'published': {'rcode': 0, 'records': [
            {'type': 1, 'ttl': inputs['refresh_ttl']}], 'ede': []},
        'first_peer': [{'edns': True}, {'edns': False}],
        'warm_peer_queries': 0,
    }
    require(report['trial'] == expected
            and report['controls_rejected'] == list(CONTROLS),
            'normalized EDNS fallback report changed')


def negative_controls(first, second, inputs):
    wrong_rcode = copy.deepcopy(second)
    wire = bytearray.fromhex(wrong_rcode[1][0]['first']['response_hex'])
    wire[3] ^= 1
    wrong_rcode[1][0]['first']['response_hex'] = wire.hex()
    no_retry = copy.deepcopy(second)
    no_retry[1][0]['first_peer'].pop()
    wrong_retry = copy.deepcopy(second)
    wrong_retry[1][0]['first_peer'][1]['query_hex'] = wrong_retry[1][0]['first_peer'][0]['query_hex']
    wrong_cache = copy.deepcopy(second)
    wrong_cache[1][0]['published']['records'][0]['ttl'] -= 1
    warm_peer = copy.deepcopy(second)
    warm_peer[1][0]['warm_peer'].append(warm_peer[1][0]['first_peer'][0])
    wrong_digest = copy.deepcopy(second)
    wrong_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    faults = (
        (wrong_rcode, 'first answer changed'),
        (no_retry, 'plain retry removed'),
        (wrong_retry, 'retry EDNS changed'),
        (wrong_cache, 'published answer changed'),
        (warm_peer, 'warm peer packet added'),
        (wrong_digest, 'independent EDNS fallback runs differ'),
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
    (args.run / 'resolver-timeout-fallback-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"EDNS timeout fallback matched in processes {first[0]['process']} "
          f"and {second[0]['process']}; {len(CONTROLS)} controls rejected")


if __name__ == '__main__':
    main()
