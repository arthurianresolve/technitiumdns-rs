#!/usr/bin/env python3
"""Freeze independently captured original core TXT and EDE source reports."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from policy_report_wire import report_text, sections


def validate_reports(rows, inputs):
    require([row['packet']['id'] for row in rows] == [case['id'] for case in inputs['queries']], 'case IDs changed')
    sources = list(inputs['sources'])
    if inputs['case'] == 'S04-EXPLAIN-003':
        modes = {(case['type'], case['reporting'], case['edns']) for case in inputs['queries']}
        require(len(rows) == 8 and modes == {(kind, report, edns) for kind in ('A', 'TXT')
                                             for report in (False, True) for edns in (False, True)},
                'Core report mode fixture is incomplete')
    for row, case in zip(rows, inputs['queries']):
        report = row['report']
        packet = row['packet']
        request = bytes.fromhex(packet['query_hex'])
        labels = [label.encode('ascii') for label in case['name'].split('.')]
        question = b''.join(bytes([len(label)]) + label for label in labels) + b'\x00'
        txt = case['type'] == 'TXT'
        edns = case['edns']
        reporting = case.get('reporting', True)
        txt_report = txt and reporting
        question += struct.pack('!HH', 16 if txt else 1, 1)
        header = struct.pack('!6H', case['id'], 0x100, 1, 0, 0, int(edns))
        opt = bytes.fromhex('00002904d0000000000000') if edns else b''
        require(request == header + question + opt, 'request differs from its input case')
        wire = bytes.fromhex(packet['udp_hex'])
        require(packet['udp_hex'] == packet['tcp_hex'], 'original report differs by transport')
        require(wire[12:12 + len(question)] == question, 'reply question differs from original')
        require(report['rcode'] == (0 if txt_report else 3) and report['ttl'] == 30, 'unexpected reply semantics')
        active = sources[:1] if case.get('remove_second_source', False) else sources
        domain = case['name'].split('.', 1)[1]
        messages = [f'source=block-list-zone; blockListUrl={url}; domain={domain}' for url in active]
        require(report['txt'] == (messages if txt_report else []), 'TXT source attribution differs')
        diagnostics = [{'code': 15, 'text': value} for value in messages] if edns and reporting and not txt else []
        require(report['ede'] == diagnostics, 'EDE source attribution differs')
        flags = (0x8100 if reporting else 0x8180) | report['rcode']
        expected_header = (case['id'], flags, 1, len(report['txt']), int(not txt_report), int(edns))
        require(struct.unpack_from('!6H', wire) == expected_header, 'wire report counts or flags differ')
        answers, authorities, additionals = sections(wire)
        require([(kind, ttl) for kind, ttl, _ in answers] == [(16, 30)] * len(report['txt'])
                and [(kind, ttl) for kind, ttl, _ in authorities] == ([(6, 30)] if not txt_report else [])
                and [kind for kind, _, _ in additionals] == ([41] if edns else []), 'unexpected wire report record types')
        require(report_text(answers, additionals) == (report['txt'], report['ede']), 'wire attribution differs from decoded reports')
    if inputs['case'] == 'S04-EXPLAIN-001':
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
    next(row['report']['ede'] for row in swapped[1] if len(row['report']['ede']) > 1).reverse()
    controls = [('swapped source labels with unchanged packet and count', (first, swapped), 'source attribution differs'),
                ('duplicated process', (first, first), 'independent processes')]
    if inputs['case'] == 'S04-EXPLAIN-003':
        changed = copy.deepcopy(first[1])
        row = next(row for row in changed if row['report']['txt'])
        packet = row['packet']
        for key in ('udp_hex', 'tcp_hex'):
            before = bytes.fromhex(packet[key])
            after = before.replace(b'blockListUrl=http://a.', b'blockListUrl=http://z.')
            require(before != after, 'missing attribution wire mutation')
            packet[key] = after.hex()
        controls.append(('changed wire attribution with the decoded reports preserved',
                         ((first[0], changed), (second[0], changed)), 'wire attribution differs'))
    for _, pair, expected in controls:
        try:
            compare(*pair, inputs)
        except ValueError as error:
            require(expected in str(error), f'control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'negative control accepted: {expected}')
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = [name for name, _, _ in controls]
    filename = args.inputs.stem.removesuffix('-inputs') + '-comparison.json'
    (args.run / filename).write_text(json.dumps(result, indent=2) + '\n')
    print(f"{len(result['reports'])} wire report cases matched over both transports in processes {first[0]['process']} and {second[0]['process']}")


if __name__ == '__main__':
    main()
