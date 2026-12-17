#!/usr/bin/env python3
"""Compare source-zero and ordinary ECS requests through the pinned UDP server."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_ecs import ROOT, validate_provenance
from compare_resolver_ecs_wire import ecs_option, question_wire
from compare_resolver_ecs_zero_coexist import validate_rows as validate_direct_rows


CONTROLS = [
    'client answer changed',
    'peer request count changed',
    'peer query changed',
    'peer observer control removed',
    'loaded assembly digest changed',
    'reused process',
]
NORMALIZATION = {
    'peer_dns_id': 'zero the first two bytes of peer query and synthetic peer response after checking equality',
    'peer_udp_source_port': 'replace with 127.0.0.1:* after checking the actual loopback source and valid port',
}


def validate_inputs(inputs):
    direct = json.loads((ROOT / 'evidence/s05/resolver-ecs-zero-coexist-inputs.json').read_bytes())
    expected = copy.deepcopy(direct)
    expected['fallback_answer'] = '192.0.2.99'
    expected['fallback_ttl'] = 90
    require(inputs == expected, 'ECS zero-coexist wire inputs differ from direct control')
    return direct


def validate_header(header, inputs):
    validate_provenance(header, inputs, 'DnsServer UDP/CacheZoneManager')
    require(header['max_source'] == inputs['max_source'], 'ECS zero-coexist wire maximum changed')
    require(header['peer_observer_control'] is True and header['quiet_window_ms'] == 50,
            'ECS zero-coexist peer observer control missing')
    require(header['forwarder_peer'] == '127.0.0.11:53011',
            'ECS zero-coexist controlled peer changed')


def normalize(rows):
    result = copy.deepcopy(rows)
    for row in result:
        if row['peer_requests']:
            for key in ('peer_query_hex', 'peer_response_hex'):
                wire = bytes.fromhex(row[key])
                row[key] = (b'\0\0' + wire[2:]).hex()
            row['peer_requester'] = '127.0.0.1:*'
    return result


def validate_rows(rows, inputs, *, normalized):
    direct_input = validate_inputs(inputs)
    direct_report = json.loads((ROOT / 'evidence/s05/resolver-ecs-zero-coexist-reference.json').read_bytes())
    require(validate_direct_rows(rows, direct_input) == direct_report['comparisons'],
            'ECS zero-coexist direct cache state changed on wire path')
    question = question_wire(inputs['name'])
    for row, scenario, direct in zip(rows, inputs['scenarios'], direct_report['rows'], strict=True):
        require(all(row[key] == direct[key] for key in direct),
                'ECS zero-coexist wire cache state differs from direct reference')
        client = ipaddress.ip_address(scenario['query']['address'])
        source = scenario['query']['source']
        zero = source == 0
        query_option = ecs_option(client, source, 0)
        query = (struct.pack('!6H', row['query_id'], 0x0100, 1, 0, 0, 1)
                 + question + struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, len(query_option))
                 + query_option)
        require(bytes.fromhex(row['query_hex']) == query,
                'ECS zero-coexist client query wire differs')
        answer = inputs['fallback_answer'] if zero else direct['selected_address']
        ttl = inputs['fallback_ttl'] if zero else inputs['ttl']
        response = (struct.pack('!6H', row['query_id'], 0x8180, 1, 1, 0, 1) + question
                    + b'\xc0\x0c\x00\x01\x00\x01' + struct.pack('!IH', ttl, 4)
                    + ipaddress.ip_address(answer).packed
                    + struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, len(query_option))
                    + query_option)
        require(bytes.fromhex(row['response_hex']) == response
                and row['wire_address'] == answer and row['wire_ttl'] == ttl
                and row['wire_scope'] == 0,
                'ECS zero-coexist client response wire differs')
        require(row['reply_peer'] == '127.0.0.1:54058'
                and row['client_source_address'] == '127.0.0.31',
                'ECS zero-coexist client endpoint differs')
        require(type(row['peer_requests']) is int and row['peer_requests'] == int(zero),
                'ECS zero-coexist peer request count differs')
        peer_keys = ('peer_query_hex', 'peer_query_ecs', 'peer_requester', 'peer_response_hex')
        if not zero:
            require(not any(key in row for key in peer_keys),
                    'ECS zero-coexist cache hit contains peer fields')
            continue
        require(all(key in row for key in peer_keys),
                'ECS zero-coexist peer observation incomplete')
        peer_query = bytes.fromhex(row['peer_query_hex'])
        peer_id = struct.unpack_from('!H', peer_query)[0]
        peer_question = (struct.pack('!6H', peer_id, 0x0100, 1, 0, 0, 1) + question
                         + struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, 0))
        require((peer_id == 0 if normalized else True)
                and peer_query == peer_question and row['peer_query_ecs'] is None,
                'ECS zero-coexist peer query wire differs')
        peer_response = (struct.pack('!6H', peer_id, 0x8180, 1, 1, 0, 0) + question
                         + b'\xc0\x0c\x00\x01\x00\x01' + struct.pack('!IH', ttl, 4)
                         + ipaddress.ip_address(answer).packed)
        require(bytes.fromhex(row['peer_response_hex']) == peer_response,
                'ECS zero-coexist synthetic peer response differs')
        if normalized:
            require(row['peer_requester'] == '127.0.0.1:*',
                    'ECS zero-coexist normalized peer endpoint differs')
        else:
            address, port = row['peer_requester'].rsplit(':', 1)
            require(address == '127.0.0.1' and port.isdecimal() and 1 <= int(port) <= 65535,
                    'ECS zero-coexist peer endpoint differs')


def compare(first, second, inputs):
    a, left = first
    b, right = second
    require(type(a['process']) is int and type(b['process']) is int
            and a['process'] > 0 and b['process'] > 0 and a['process'] != b['process'],
            'ECS zero-coexist wire captures reused a process')
    header = {key: value for key, value in a.items() if key != 'process'}
    other = {key: value for key, value in b.items() if key != 'process'}
    validate_header(header, inputs)
    validate_header(other, inputs)
    require(header == other, 'ECS zero-coexist wire provenance differs')
    validate_rows(left, inputs, normalized=False)
    validate_rows(right, inputs, normalized=False)
    normalized_left, normalized_right = normalize(left), normalize(right)
    require(normalized_left == normalized_right, 'independent ECS zero-coexist wire observations differ')
    validate_rows(normalized_left, inputs, normalized=True)
    return {'provenance': header, 'rows': normalized_left, 'normalization': NORMALIZATION}


def negative_controls(first, second, inputs):
    changes = []
    wrong_answer = copy.deepcopy(second)
    wrong_answer[1][0]['wire_address'] = '192.0.2.98'
    changes.append((wrong_answer, 'client response wire differs'))
    wrong_count = copy.deepcopy(second)
    wrong_count[1][0]['peer_requests'] = 0
    changes.append((wrong_count, 'peer request count differs'))
    wrong_query = copy.deepcopy(second)
    wrong_query[1][0]['peer_query_hex'] = (wrong_query[1][0]['peer_query_hex'][:4]
                                            + '0000' + wrong_query[1][0]['peer_query_hex'][8:])
    changes.append((wrong_query, 'peer query wire differs'))
    no_observer = copy.deepcopy(second)
    no_observer[0]['peer_observer_control'] = False
    changes.append((no_observer, 'peer observer control missing'))
    bad_digest = copy.deepcopy(second)
    bad_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    changes.append((bad_digest, 'loaded assembly digest differs'))
    for label, (changed, message) in zip(CONTROLS[:-1], changes, strict=True):
        try:
            compare(first, changed, inputs)
        except ValueError as error:
            require(message in str(error), f'{label} failed for the wrong reason: {error}')
        else:
            raise ValueError(f'ECS zero-coexist wire control accepted: {label}')
    try:
        compare(first, first, inputs)
    except ValueError as error:
        require('reused a process' in str(error), 'reused process failed for the wrong reason')
    else:
        raise ValueError('ECS zero-coexist wire reused-process control accepted')


def validate_reference(report, inputs, input_bytes):
    validate_header(report['provenance'], inputs)
    validate_rows(report['rows'], inputs, normalized=True)
    require(report['normalization'] == NORMALIZATION
            and report['controls_rejected'] == CONTROLS,
            'ECS zero-coexist wire comparator metadata differs')
    require(report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'ECS zero-coexist wire input digest differs')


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
    (args.run / 'resolver-ecs-zero-coexist-wire-comparison.json').write_text(
        json.dumps(report, indent=2) + '\n')
    print(f"{len(report['rows'])} ECS zero-coexist wire cases agreed in processes "
          f"{first[0]['process']} and {second[0]['process']}; {len(CONTROLS)} controls rejected")


if __name__ == '__main__':
    main()
