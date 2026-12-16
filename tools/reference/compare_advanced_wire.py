#!/usr/bin/env python3
"""Verify two independent Advanced Blocking captures and freeze the synthetic replies."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from policy_report_wire import report_text, sections


def validate_wire(results, inputs):
    queries = inputs['queries']
    require(len(results) == len(queries), 'capture is missing query cases')
    groups = {group['name'] for group in inputs['config']['advanced']['groups']}
    types = {'A': 1, 'NS': 2, 'SOA': 6, 'MX': 15, 'TXT': 16, 'AAAA': 28}
    for row, query in zip(results, queries):
        require(row['id'] == query['id'], 'case IDs changed')
        require(row['group'] in groups, 'unexpected group')
        require(type(row['allowed']) is bool, 'missing allow decision')
        labels = [label.encode('ascii') for label in query['name'].split('.')]
        question = b''.join(bytes([len(label)]) + label for label in labels) + b'\x00'
        question += struct.pack('!HH', types[query['type']], 1)
        opt = bytes.fromhex('00002904d0000000000000') if query['edns'] else b''
        header = struct.pack('!6H', row['id'], 0x100, 1, 0, 0, int(query['edns']))
        require(bytes.fromhex(row['query_hex']) == header + question + opt, 'query differs from its pinned input')
        if row['response_hex'] is None:
            continue
        require(not row['allowed'], 'reply conflicts with an allow decision')
        payload = bytes.fromhex(row['response_hex'])
        identifier, flags, questions, _, _, _ = struct.unpack_from('!6H', payload)
        require(identifier == row['id'] and questions == 1 and flags & 0x8000, 'reply header differs')
        require(payload[12:12 + len(question)] == question, 'reply question differs')


def validate_handoff(results, inputs):
    handoff = inputs.get('source_handoff')
    if handoff is None:
        return
    rows = {row['id']: row for row in results}
    old, new = (handoff[key].encode('ascii') for key in ('old_source', 'new_source'))
    require(len(old) == len(new) and old != new, 'invalid handoff source labels')
    for pair in handoff['pairs']:
        before, after = (rows[pair[phase]] for phase in ('before', 'after'))
        require(before['group'] == after['group'], 'source handoff changed the reporting group')
        require(before['response_hex'] and after['response_hex'], 'missing source handoff response')
        previous, current = (bytes.fromhex(row['response_hex'])[2:] for row in (before, after))
        count = int(pair['reported'])
        require(previous.count(old) == current.count(new) == count
                and new not in previous and old not in current,
                'source handoff did not change the report as expected')
        require(previous.replace(old, new) == current, 'source handoff changed other reply bytes')


def validate_report_modes(results, inputs):
    if inputs['case'] != 'S04-EXPLAIN-004':
        return
    group, = inputs['config']['advanced']['groups']
    feed, = inputs['config']['feeds']
    address, = group['response']['ipv4']
    modes = {(query['type'], query['reporting'], query['edns']) for query in inputs['queries']}
    require(len(results) == 8 and modes == {(kind, report, edns) for kind in ('A', 'TXT')
                                            for report in (False, True) for edns in (False, True)},
            'Advanced report mode fixture is incomplete')
    for row, query in zip(results, inputs['queries'], strict=True):
        require(row['group'] == group['name'] and not row['allowed'] and row['response_hex'],
                'Advanced report mode changed policy selection')
        wire = bytes.fromhex(row['response_hex'])
        reporting, edns = query['reporting'], query['edns']
        ipv4 = query['type'] == 'A'
        txt_report = not ipv4 and reporting
        txt_nodata = not ipv4 and not reporting
        opt = edns and not txt_report
        header = (query['id'], 0x8100 if reporting else 0x8180, 1, int(not txt_nodata), int(txt_nodata), int(opt))
        require(struct.unpack_from('!6H', wire) == header, 'Advanced reporting section counts or flags differ')
        answers, authorities, additionals = sections(wire)
        if ipv4:
            require(answers == [(1, 30, ipaddress.IPv4Address(address).packed)], 'reporting changed the blocked address')
        if txt_report:
            require([(kind, ttl) for kind, ttl, _ in answers] == [(16, 30)], 'unexpected TXT report type or TTL')
        require([(kind, ttl) for kind, ttl, _ in authorities] == ([(6, 30)] if txt_nodata else [])
                and [kind for kind, _, _ in additionals] == ([41] if opt else []), 'unexpected Advanced report record types')
        message = (f"source=advanced-blocking-app; group={group['name']}; "
                   f"blockListUrl={feed['url']}; domain={query['name']}")
        diagnostics = [{'code': 15, 'text': message}] if ipv4 and reporting and edns else []
        require(report_text(answers, additionals) == ([message] if txt_report else [], diagnostics),
                'Advanced reporting wire attribution differs')


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(left['process'] != right['process'], 'capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    require(provenance == {key: value for key, value in right.items() if key != 'process'}, 'process provenance drift')
    validate_wire(first_rows, inputs)
    validate_wire(second_rows, inputs)
    require(first_rows == second_rows, 'original Advanced Blocking replies differ')
    validate_handoff(first_rows, inputs)
    validate_report_modes(first_rows, inputs)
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
    changed = copy.deepcopy(second)
    control = inputs.get('attribution_control', {
        'id': 413,
        'source': 'https://hosts.fixture.example/',
        'replacement': 'https://other.fixture.example/',
    })
    row = next(item for item in changed[1] if item['id'] == control['id'])
    packet = bytes.fromhex(row['response_hex'])
    before = control['source'].encode('ascii')
    after = control['replacement'].encode('ascii')
    require(len(before) == len(after) and before != after, 'invalid source mutation')
    require(packet.count(before) == 1, 'missing positive source control')
    row['response_hex'] = packet.replace(before, after).hex()
    controls = [('changed list attribution with the same address answer', (first, changed), 'replies differ'),
                ('duplicated process', (first, first), 'independent processes')]
    if inputs['case'] == 'S04-EXPLAIN-004':
        controls.append(('both processes agreed on an incorrect report label',
                         ((first[0], changed[1]), changed), 'wire attribution differs'))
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
    print(f"{len(result['packets'])} Advanced Blocking wire cases matched in processes {first[0]['process']} and {second[0]['process']}")


if __name__ == '__main__':
    main()
