#!/usr/bin/env python3
"""Compare pinned full-live-cache admission through the original UDP resolver."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_ecs_wire import question_wire


ROOT = Path(__file__).resolve().parents[2]
EXPECTED = {
    'case': 'S05-CACHE-ADMISSION-001',
    'names': ['a.cache-admission.lab.example.com', 'b.cache-admission.lab.example.com'],
    'answers': ['192.0.2.1', '192.0.2.2'],
    'ttl': 120,
    'udp_limit': 1232,
    'max_entries': 1,
    'first_id': 32400,
    'observation_ms': 50,
    'steps': ['a', 'a', 'b', 'b', 'a'],
}
COUNTS = [1, 0, 1, 0, 0]
ENTRIES = [1, 1, 2, 2, 2]
CONTROLS = [
    'changed warm A answer', 'hidden warm peer request',
    'removed retained live entry', 'changed cache entry count',
    'changed peer query', 'removed peer observer control',
    'changed loaded assembly digest', 'reused process',
]
NORMALIZATION = {
    'peer_dns_id': 'zero after checking query-response equality',
    'peer_udp_source_port': 'replace valid 127.0.0.1 port with *',
}


def validate_header(header, inputs):
    require(header['culture'] == 'en-US' and header['runtime'] == '10.0.16'
            and header['path'] == 'DnsServer UDP/Forwarder'
            and header['case_id'] == inputs['case']
            and header['peer_observer_control'] is True
            and header['forwarder_peer'] == '127.0.0.11:53011'
            and header['max_entries'] == 1 and header['initial_entries'] == 0
            and header['observation_ms'] == 50,
            'cache admission provenance or observer control differs')
    assemblies = header['assemblies']
    require({item['identity'].split(',')[0] for item in assemblies} ==
            {'DnsServerCore', 'TechnitiumLibrary.Net', 'DnsServerCore.ApplicationCommon'}
            and len(assemblies) == 3, 'cache admission assembly identities differ')
    build = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_text())
    core = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_text())
    expected_hashes = dict(build['build_sha256'])
    expected_hashes['DnsServerCore.ApplicationCommon'] = next(
        item['sha256'] for item in core['provenance']['assemblies']
        if item['identity'].startswith('DnsServerCore.ApplicationCommon, '))
    require(all(item['sha256'] == expected_hashes[item['identity'].split(',')[0]]
                for item in assemblies), 'cache admission loaded assembly digest differs')


def packet(query_hex, response_hex, name, answer, ident, inputs, *, peer=False):
    question = question_wire(name)
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, 0)
    query = struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + question + opt
    require(bytes.fromhex(query_hex) == query,
            'cache admission peer query differs' if peer else 'cache admission client query differs')
    answer_rr = (b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, inputs['ttl'], 4)
                 + ipaddress.ip_address(answer).packed)
    response = struct.pack('!6H', ident, 0x8180, 1, 1, 0, 1) + question + answer_rr + opt
    require(bytes.fromhex(response_hex) == response,
            'cache admission peer A response differs' if peer else 'cache admission client A answer differs')
    return {'id': ident, 'name': name, 'answer': answer, 'ttl': inputs['ttl']}


def validate_trial(trial, inputs, *, normalized=False):
    require(inputs == EXPECTED, 'cache admission input membership differs')
    require(trial['case'] == inputs['case'] and len(trial['rows']) == len(COUNTS),
            'cache admission case or row count differs')
    responses = []
    for index, row in enumerate(trial['rows']):
        label = inputs['steps'][index]
        item = int(label == 'b')
        name, answer = inputs['names'][item], inputs['answers'][item]
        require(row['step'] == label, 'cache admission step identity differs')
        responses.append(packet(row['query_hex'], row['response_hex'], name, answer,
                                inputs['first_id'] + index, inputs))
        count = COUNTS[index]
        require(row['peer_requests'] == count and (row['peer'] is None) == (count == 0),
                'cache admission peer count differs')
        require(row['cache_entries'] == ENTRIES[index], 'cache admission entry count differs')
        retained = [{'name': inputs['names'][entry], 'address': inputs['answers'][entry],
                     'ttl': inputs['ttl'], 'expired': False}
                    for entry in range(ENTRIES[index])]
        require(row['retained'] == retained, 'cache admission retained entries differ')
        if not count:
            continue
        peer = row['peer']
        query = bytes.fromhex(peer['query_hex'])
        response = bytes.fromhex(peer['response_hex'])
        require(len(query) >= 2 and len(response) >= 2 and query[:2] == response[:2],
                'cache admission peer transaction ID differs')
        peer_id = struct.unpack_from('!H', query)[0]
        if normalized:
            require(peer_id == 0 and peer['requester'] == '127.0.0.1:*',
                    'cache admission normalized peer source differs')
        else:
            address, port = peer['requester'].rsplit(':', 1)
            require(address == '127.0.0.1' and port.isdecimal() and
                    1 <= int(port) <= 65535, 'cache admission peer source differs')
        packet(peer['query_hex'], peer['response_hex'], name, answer, peer_id, inputs, peer=True)
    return {'responses': responses, 'peer_requests': COUNTS,
            'cache_entries': ENTRIES, 'final_retained': trial['rows'][-1]['retained']}


def normalize(trial):
    result = copy.deepcopy(trial)
    for row in result['rows']:
        peer = row['peer']
        if peer is None:
            continue
        for field in ('query_hex', 'response_hex'):
            peer[field] = '0000' + peer[field][4:]
        peer['requester'] = '127.0.0.1:*'
    return result


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int
            and left['process'] > 0 and right['process'] > 0
            and left['process'] != right['process'],
            'cache admission captures reused a process')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    validate_header(provenance, inputs)
    validate_header(other, inputs)
    require(provenance == other, 'cache admission provenance differs')
    require(len(first_rows) == len(second_rows) == 1,
            'cache admission observation count differs')
    result = validate_trial(first_rows[0], inputs)
    require(validate_trial(second_rows[0], inputs) == result,
            'cache admission second process differs')
    normalized_first, normalized_second = normalize(first_rows[0]), normalize(second_rows[0])
    require(normalized_first == normalized_second,
            'cache admission independent packet observations differ')
    validate_trial(normalized_first, inputs, normalized=True)
    return {'provenance': provenance, 'trial': normalized_first,
            'comparison': result, 'normalization': NORMALIZATION}


def negative_controls(first, second, inputs):
    faults = []
    answer = copy.deepcopy(second)
    wire = answer[1][0]['rows'][4]['response_hex']
    require(wire.count('c0000201') == 1, 'cache admission A control missing answer')
    answer[1][0]['rows'][4]['response_hex'] = wire.replace('c0000201', 'c0000202')
    faults.append((answer, 'client A answer differs'))
    hidden = copy.deepcopy(second)
    hidden[1][0]['rows'][4]['peer_requests'] = 1
    faults.append((hidden, 'peer count differs'))
    removed = copy.deepcopy(second)
    removed[1][0]['rows'][4]['retained'].pop(0)
    faults.append((removed, 'retained entries differ'))
    count = copy.deepcopy(second)
    count[1][0]['rows'][4]['cache_entries'] = 1
    faults.append((count, 'entry count differs'))
    peer_query = copy.deepcopy(second)
    wire = peer_query[1][0]['rows'][0]['peer']['query_hex']
    require(wire.count('0161') == 1, 'cache admission peer query control missing name')
    peer_query[1][0]['rows'][0]['peer']['query_hex'] = wire.replace('0161', '0162')
    faults.append((peer_query, 'peer query differs'))
    observer = copy.deepcopy(second)
    observer[0]['peer_observer_control'] = False
    faults.append((observer, 'observer control differs'))
    digest = copy.deepcopy(second)
    digest[0]['assemblies'][0]['sha256'] = '0' * 64
    faults.append((digest, 'loaded assembly digest differs'))
    for label, (fault, message) in zip(CONTROLS[:-1], faults, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'{label} failed for wrong reason: {error}')
        else:
            raise ValueError(f'cache admission control accepted: {label}')
    try:
        compare(first, first, inputs)
    except ValueError as error:
        require('reused a process' in str(error), 'reused process failed for wrong reason')
    else:
        raise ValueError('cache admission reused-process control accepted')


def validate_reference(report, inputs, input_bytes):
    validate_header(report['provenance'], inputs)
    require(report['comparison'] == validate_trial(report['trial'], inputs, normalized=True)
            and report['normalization'] == NORMALIZATION
            and report['controls_rejected'] == CONTROLS
            and report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'stored cache admission comparison, controls or input digest differs')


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
    (args.run / 'resolver-cache-admission-comparison.json').write_text(
        json.dumps(report, indent=2) + '\n')
    print(f"One full-live-cache schedule agreed in processes {first[0]['process']} "
          f"and {second[0]['process']}; {len(CONTROLS)} controls rejected")


if __name__ == '__main__':
    main()
