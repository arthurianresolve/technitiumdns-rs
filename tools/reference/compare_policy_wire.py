#!/usr/bin/env python3
"""Freeze independently captured original core blocking replies on UDP and TCP."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require


def validate_packets(results, inputs):
    required_ids = [case['id'] for case in inputs['queries']]
    require([row['id'] for row in results] == required_ids, 'case IDs changed')
    for row, case in zip(results, inputs['queries']):
        request = bytes.fromhex(row['query_hex'])
        header = struct.pack('!6H', case['id'], 0x110 if case['cd'] else 0x100,
                             1, 0, 0, int(case['edns']))
        labels = [label.encode('ascii') for label in case['name'].split('.')]
        question = b''.join(bytes([len(label)]) + label for label in labels) + b'\x00'
        record_type = {'A': 1, 'MX': 15, 'TXT': 16, 'AAAA': 28}[case['type']]
        question += struct.pack('!HH', record_type, 1)
        opt = bytes.fromhex('00002904d0000000000000') if case['edns'] else b''
        require(request == header + question + opt, 'request differs from its input case')
        for key in ('udp_hex', 'tcp_hex'):
            payload = bytes.fromhex(row[key])
            identifier, flags, questions, answers, authority, additionals = struct.unpack_from('!6H', payload)
            require(identifier == row['id'], 'response ID differs')
            require(flags == 0x8183 and (questions, answers, authority, additionals) == (1, 0, 1, int(case['edns'])),
                    'blocking response was not NXDOMAIN with one SOA')
            require(payload[12:12 + len(question)] == question, 'reply question differs from the original')
        require(row['udp_hex'] == row['tcp_hex'], 'original transports disagree')


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(left['process'] != right['process'], 'capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    require(provenance == {key: value for key, value in right.items() if key != 'process'}, 'process provenance drift')
    for results in (first_rows, second_rows):
        validate_packets(results, inputs)
    require(first_rows == second_rows, 'original wire observations differ')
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
    bad = copy.deepcopy(second)
    packet = bad[1][0]
    for key in ('udp_hex', 'tcp_hex'):
        packet[key] = packet[key][:-2] + '1f'
    for control, expected in ((bad, 'wire observations differ'), (first, 'independent processes')):
        try:
            compare(first, control, inputs)
        except ValueError as error:
            require(expected in str(error), f'control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'negative control accepted: {expected}')
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = ['altered packet byte', 'duplicated process']
    (args.run / 'core-wire-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"{len(result['packets'])} wire cases matched over both transports in processes {first[0]['process']} and {second[0]['process']}")


if __name__ == '__main__':
    main()
