#!/usr/bin/env python3
"""Compare isolated CNAME replies, original policy groups and forwarder calls."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require


def validate_cname(rows, inputs):
    cases = inputs['cases']
    require([(r['id'], r['test']) for r in rows] == [(c['id'], c['name']) for c in cases],
            'missing, repeated or unexpected CNAME case')
    alias = inputs['chain'][0]
    advanced = inputs.get('advanced')
    groups = {group['name'] for group in advanced['groups']} if advanced else set()
    wire_name = b''.join(bytes([len(label)]) + label.encode('ascii') for label in alias.split('.')) + b'\x00'
    types = {'A': 1, 'TXT': 16, 'AAAA': 28}
    for row, case in zip(rows, cases):
        question = wire_name + struct.pack('!HH', types[case.get('type', 'A')], 1)
        has_edns = int(case['edns'])
        flags = 0x100 | (0x10 if case['cd'] else 0)
        opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, 0) if has_edns else b''
        query = struct.pack('!6H', case['id'], flags, 1, 0, 0, has_edns) + question + opt
        require(bytes.fromhex(row['query_hex']) == query, 'CNAME fixture question differs')
        packet = bytes.fromhex(row['response_hex'])
        ident, flags, questions, answers, authority, additional = struct.unpack_from('!6H', packet)
        require(ident == case['id'] and flags & 0x8100 == 0x8100 and questions == 1
                and packet[12:12 + len(question)] == question and row['question'] == alias,
                'CNAME reply lost the original client question')
        require(answers == len(row['answers']) and authority == len(row['authority'])
                and additional == has_edns and (row['ede'] is not None) == bool(has_edns),
                'CNAME wire section counts differ')
        if advanced:
            peer = ipaddress.ip_address(case['client'])
            listener = '[::1]:54055' if peer.version == 6 else '127.0.0.1:54055'
            require(row['client'] == str(peer) and row['listener'] == listener, 'CNAME client or listener differs')
            require(row['selected_group'] in groups, 'invalid CNAME app group observation')
            direct_block = case.get('direct_block', False)
        else:
            direct_block = case['blocked'] == alias and case['allowed'] is None
        calls = [] if direct_block else inputs['chain']
        require(row['peer_queries'] == calls, 'CNAME peer calls differ from the observed chain')
    require(any(row['peer_queries'] for row in rows), 'CNAME observer has no positive call')
    require(any(not row['peer_queries'] for row in rows), 'CNAME observer has no direct-block control')


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(left['process'] != right['process'], 'capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    require(provenance == {key: value for key, value in right.items() if key != 'process'},
            'process provenance drift')
    require(provenance['observation_ms'] == 50 and provenance['culture'] == 'en-US',
            'incomplete CNAME observation provenance')
    validate_cname(first_rows, inputs)
    validate_cname(second_rows, inputs)
    require(first_rows == second_rows, 'original CNAME observations differ')
    return {'provenance': provenance, 'packets': first_rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f'reference-{capture}.jsonl') for capture in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    result = compare(first, second, inputs)
    wrong_calls = copy.deepcopy(second)
    next(row for row in wrong_calls[1] if row['peer_queries'])['peer_queries'].pop()
    wrong_data = copy.deepcopy(second)
    next(row for row in wrong_data[1] if row['answers'])['answers'][0]['data'] = 'other.example'
    controls = [
        ('missing peer call with the original reply', wrong_calls, 'peer calls differ'),
        ('changed target with unchanged section counts', wrong_data, 'original CNAME observations differ'),
        ('duplicated process', first, 'independent processes'),
    ]
    if 'advanced' in inputs:
        wrong_group = copy.deepcopy(second)
        row = wrong_group[1][0]
        row['selected_group'] = next(group['name'] for group in inputs['advanced']['groups']
                                     if group['name'] != row['selected_group'])
        controls.append(('changed group with the original reply', wrong_group, 'original CNAME observations differ'))
    for _, control, expected in controls:
        try:
            compare(first, control, inputs)
        except ValueError as error:
            require(expected in str(error), f'control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'negative control accepted: {expected}')
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = [name for name, _, _ in controls]
    (args.run / 'cname-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"{len(result['packets'])} CNAME cases matched in processes {first[0]['process']} and {second[0]['process']}")


if __name__ == '__main__':
    main()
