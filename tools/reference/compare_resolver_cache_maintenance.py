#!/usr/bin/env python3
"""Compare a controlled pinned cache maintenance pass after live overfill."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_cache_admission import validate_header, packet, normalize


EXPECTED = {
    'case': 'S05-CACHE-MAINTENANCE-001',
    'names': ['a.cache-admission.lab.example.com', 'b.cache-admission.lab.example.com'],
    'answers': ['192.0.2.1', '192.0.2.2'],
    'ttl': 120,
    'udp_limit': 1232,
    'max_entries': 1,
    'first_id': 32500,
    'observation_ms': 50,
    'age_gap_ms': 1600,
    'steps': ['a', 'a', 'b', 'b', 'b', 'a'],
}
PEER_COUNTS = [1, 0, 1, 0, 0, 1]
ENTRY_COUNTS = [1, 1, 2, 2, 1, 2]
RETAINED = [[0], [0], [0, 1], [0, 1], [1], [0, 1]]
CONTROLS = [
    'maintenance removed count', 'maintenance retained entry',
    'aged retained TTL outside bound',
    'warm post-maintenance peer request', 'cold post-maintenance peer request',
    'loaded assembly digest', 'reused process',
]
NORMALIZATION = {
    'peer_dns_id': 'zero after checking query-response equality',
    'peer_udp_source_port': 'replace valid 127.0.0.1 port with *',
    'aged_retained_ttl': 'require 117..119 seconds for the first live A at steps 2 and 3, then write 118',
}


def retained(inputs, indexes):
    return [{'name': inputs['names'][index], 'address': inputs['answers'][index],
             'ttl': inputs['ttl'], 'expired': False} for index in indexes]


def validate_trial(trial, inputs, *, normalized=False):
    require(inputs == EXPECTED, 'cache maintenance input membership differs')
    require(trial['case'] == inputs['case'] and len(trial['rows']) == len(PEER_COUNTS),
            'cache maintenance case or row count differs')
    maintenance = trial['maintenance']
    require(maintenance == {'after_step': 3, 'removed_entries': 1,
                            'cache_entries': 1, 'retained': retained(inputs, [1])},
            'cache maintenance removal or retained entry differs')
    responses = []
    for index, row in enumerate(trial['rows']):
        label = inputs['steps'][index]
        entry = int(label == 'b')
        require(row['step'] == label, 'cache maintenance step identity differs')
        responses.append(packet(row['query_hex'], row['response_hex'],
                                inputs['names'][entry], inputs['answers'][entry],
                                inputs['first_id'] + index, inputs))
        require(row['peer_requests'] == PEER_COUNTS[index]
                and (row['peer'] is None) == (PEER_COUNTS[index] == 0),
                'cache maintenance peer count differs')
        expected_retained = retained(inputs, RETAINED[index])
        actual_retained = copy.deepcopy(row['retained'])
        if index in (2, 3):
            require(len(actual_retained) == 2
                    and type(actual_retained[0]['ttl']) is int
                    and (normalized and actual_retained[0]['ttl'] == 118
                         or not normalized and 117 <= actual_retained[0]['ttl'] <= 119),
                    'cache maintenance aged retained TTL differs')
            actual_retained[0]['ttl'] = inputs['ttl']
        require(row['cache_entries'] == ENTRY_COUNTS[index]
                and actual_retained == expected_retained,
                'cache maintenance retained entries differ')
        if not PEER_COUNTS[index]:
            continue
        peer = row['peer']
        query = bytes.fromhex(peer['query_hex'])
        response = bytes.fromhex(peer['response_hex'])
        require(len(query) >= 2 and len(response) >= 2 and query[:2] == response[:2],
                'cache maintenance peer transaction ID differs')
        peer_id = struct.unpack_from('!H', query)[0]
        if normalized:
            require(peer_id == 0 and peer['requester'] == '127.0.0.1:*',
                    'cache maintenance normalized peer source differs')
        else:
            address, port = peer['requester'].rsplit(':', 1)
            require(address == '127.0.0.1' and port.isdecimal() and
                    1 <= int(port) <= 65535, 'cache maintenance peer source differs')
        packet(peer['query_hex'], peer['response_hex'], inputs['names'][entry],
               inputs['answers'][entry], peer_id, inputs, peer=True)
    return {'responses': responses, 'peer_requests': PEER_COUNTS,
            'cache_entries': ENTRY_COUNTS, 'maintenance': maintenance,
            'final_retained': trial['rows'][-1]['retained']}


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int
            and left['process'] > 0 and right['process'] > 0
            and left['process'] != right['process'],
            'cache maintenance captures reused a process')
    first_header = {key: value for key, value in left.items() if key != 'process'}
    second_header = {key: value for key, value in right.items() if key != 'process'}
    validate_header(first_header, inputs)
    validate_header(second_header, inputs)
    require(first_header == second_header, 'cache maintenance provenance differs')
    require(len(first_rows) == len(second_rows) == 1,
            'cache maintenance observation count differs')
    result = validate_trial(first_rows[0], inputs)
    require(validate_trial(second_rows[0], inputs) == result,
            'cache maintenance second process differs')
    normalized_first, normalized_second = normalize(first_rows[0]), normalize(second_rows[0])
    for trial in (normalized_first, normalized_second):
        for index in (2, 3):
            trial['rows'][index]['retained'][0]['ttl'] = 118
    require(normalized_first == normalized_second,
            'cache maintenance independent packet observations differ')
    validate_trial(normalized_first, inputs, normalized=True)
    return {'provenance': first_header, 'trial': normalized_first,
            'comparison': result, 'normalization': NORMALIZATION}


def negative_controls(first, second, inputs):
    faults = []
    removed = copy.deepcopy(second)
    removed[1][0]['maintenance']['removed_entries'] = 0
    faults.append((removed, 'removal or retained entry differs'))
    retained_row = copy.deepcopy(second)
    retained_row[1][0]['maintenance']['retained'][0]['name'] = inputs['names'][0]
    faults.append((retained_row, 'removal or retained entry differs'))
    aged_ttl = copy.deepcopy(second)
    aged_ttl[1][0]['rows'][2]['retained'][0]['ttl'] = 120
    faults.append((aged_ttl, 'aged retained TTL differs'))
    warm = copy.deepcopy(second)
    warm[1][0]['rows'][4]['peer_requests'] = 1
    faults.append((warm, 'peer count differs'))
    cold = copy.deepcopy(second)
    cold[1][0]['rows'][5]['peer_requests'] = 0
    faults.append((cold, 'peer count differs'))
    digest = copy.deepcopy(second)
    digest[0]['assemblies'][0]['sha256'] = '0' * 64
    faults.append((digest, 'loaded assembly digest differs'))
    for label, (fault, message) in zip(CONTROLS[:-1], faults, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'{label} failed for wrong reason: {error}')
        else:
            raise ValueError(f'cache maintenance control accepted: {label}')
    try:
        compare(first, first, inputs)
    except ValueError as error:
        require('reused a process' in str(error), 'reused process failed for wrong reason')
    else:
        raise ValueError('cache maintenance reused-process control accepted')


def validate_reference(report, inputs, input_bytes):
    validate_header(report['provenance'], inputs)
    require(report['comparison'] == validate_trial(report['trial'], inputs, normalized=True)
            and report['normalization'] == NORMALIZATION
            and report['controls_rejected'] == CONTROLS
            and report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'stored cache maintenance comparison, controls or input digest differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f'reference-{tag}.jsonl') for tag in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    report = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    report['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    report['controls_rejected'] = CONTROLS
    (args.run / 'resolver-cache-maintenance-comparison.json').write_text(
        json.dumps(report, indent=2) + '\n')
    print(f"One cache maintenance schedule agreed in processes {first[0]['process']} "
          f"and {second[0]['process']}; {len(CONTROLS)} controls rejected")


if __name__ == '__main__':
    main()
