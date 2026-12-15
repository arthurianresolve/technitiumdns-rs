#!/usr/bin/env python3
"""Freeze independently captured original core TXT and EDE source reports."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require


def validate_reports(rows, inputs):
    require([row['packet']['id'] for row in rows] == [case['id'] for case in inputs['queries']], 'case IDs changed')
    sources = list(inputs['sources'])
    for row, case in zip(rows, inputs['queries']):
        report = row['report']
        packet = row['packet']
        request = bytes.fromhex(packet['query_hex'])
        labels = [label.encode('ascii') for label in case['name'].split('.')]
        question = b''.join(bytes([len(label)]) + label for label in labels) + b'\x00'
        txt = case['type'] == 'TXT'
        edns = case['edns']
        question += struct.pack('!HH', 16 if txt else 1, 1)
        header = struct.pack('!6H', case['id'], 0x100, 1, 0, 0, int(edns))
        opt = bytes.fromhex('00002904d0000000000000') if edns else b''
        require(request == header + question + opt, 'request differs from its input case')
        wire = bytes.fromhex(packet['udp_hex'])
        require(packet['udp_hex'] == packet['tcp_hex'], 'original report differs by transport')
        require(wire[12:12 + len(question)] == question, 'reply question differs from original')
        require(report['rcode'] == (0 if txt else 3) and report['ttl'] == 30, 'unexpected reply semantics')
        active = sources[:1] if case['remove_second_source'] else sources
        domain = case['name'].split('.', 1)[1]
        messages = [f'source=block-list-zone; blockListUrl={url}; domain={domain}' for url in active]
        require(report['txt'] == (messages if txt else []), 'TXT source attribution differs')
        require(report['ede'] == ([{'code': 15, 'text': value} for value in messages] if edns else []), 'EDE source attribution differs')
        expected_header = (case['id'], 0x8100 | report['rcode'], 1, len(report['txt']), int(not txt), int(edns))
        require(struct.unpack_from('!6H', wire) == expected_header, 'wire report counts or flags differ')
    for a, b in ((0, 4), (1, 3), (5, 7)):
        require(rows[a]['packet']['udp_hex'][4:] == rows[b]['packet']['udp_hex'][4:], 'repeated wire answer changed')


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(left['process'] != right['process'], 'capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    require(provenance == {key: value for key, value in right.items() if key != 'process'}, 'process provenance drift')
    validate_reports(first_rows, inputs)
    validate_reports(second_rows, inputs)
    require(first_rows == second_rows, 'original wire observations differ')
    return {'provenance': provenance, 'reports': first_rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f'reference-{capture}.jsonl') for capture in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    result = compare(first, second, inputs)
    swapped = copy.deepcopy(second)
    swapped[1][1]['report']['ede'].reverse()
    for control, expected in ((swapped, 'source attribution differs'), (first, 'independent processes')):
        try:
            compare(first, control, inputs)
        except ValueError as error:
            require(expected in str(error), f'control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'negative control accepted: {expected}')
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = ['swapped source labels with unchanged packet and count', 'duplicated process']
    (args.run / 'core-report-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"{len(result['reports'])} wire report cases matched over both transports in processes {first[0]['process']} and {second[0]['process']}")


if __name__ == '__main__':
    main()
