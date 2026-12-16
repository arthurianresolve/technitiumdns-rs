#!/usr/bin/env python3
"""Compare two pinned-server captures of a client EDNS option during validation."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_validation import peer_matches, same_record
from policy_report_wire import report_text, sections


CONTROLS = (
    'client option removed from request',
    'peer option observation changed',
    'wire AD changed',
    'reused process',
)


def normalize(capture, inputs):
    (header, rows), peer = capture
    trial = inputs['trials'][0]
    query = inputs['queries'][0]
    require(header['scenario'] == trial['scenario'] and header['validation'] is True
            and len(rows) == 1 and header['culture'] == 'en-US'
            and header['observation_ms'] == inputs['observation_ms'],
            'EDNS validation capture identity changed')
    require(type(header['process']) is int and header['process'] > 0,
            'EDNS validation process missing')
    peer_matches(peer, {'validation': True, 'scenario': 'signed'}, inputs)
    require(all(type(item.get('unknown_edns')) is bool for item in peer),
            'EDNS peer option observation missing')
    require(all(item['unknown_edns'] is False for item in peer),
            'EDNS validation peer forwarded client option')

    row = rows[0]
    ident = inputs['first_id']
    question = b''.join(bytes([len(label)]) + label.encode('ascii')
                        for label in inputs['name'].split('.')) + b'\x00' + struct.pack('!HH', 1, 1)
    option = trial['client_unknown_edns']
    option_data = bytes.fromhex(option['data_hex'])
    opt_data = struct.pack('!HH', option['code'], len(option_data)) + option_data
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0x8000, len(opt_data)) + opt_data
    expected_query = struct.pack('!6H', ident, 0x100, 1, 0, 0, 1) + question + opt
    require(row['phase'] == query['phase'] == 'cold' and row['id'] == ident
            and row['cd'] is False and row['peer_queries'] == len(peer)
            and bytes.fromhex(row['query_hex']) == expected_query,
            'EDNS validation client request differs')

    wire = bytes.fromhex(row['response_hex'])
    answers, authority, additional = sections(wire, answer_owner=inputs['name'])
    wire_id, flags, questions = struct.unpack_from('!HHH', wire)
    require(wire_id == ident and questions == 1 and wire[12:12 + len(question)] == question
            and flags & 0xFFC0 == 0x8180 and flags & 0xF == row['rcode']
            and bool(flags & 0x20) is row['ad'] and bool(flags & 0x10) is row['cd'],
            'EDNS validation reply header observation differs')
    require(not authority and len(additional) == 1 and additional[0][0] == 41,
            'EDNS validation reply authority or OPT differs')
    _, ede = report_text((), additional)
    require(ede == row['ede'] and [kind for kind, _, _ in answers] == row['answers'],
            'EDNS validation reply records differ from the wire')
    addresses = [str(ipaddress.IPv4Address(body)) for kind, _, body in answers if kind == 1]
    signatures = []
    for kind, _, body in answers:
        if kind == 46:
            require(len(body) >= 18 + 1 + 64, 'EDNS validation RRSIG truncated')
            covered, algorithm = struct.unpack_from('!HB', body)
            signatures.append({'type_covered': covered, 'algorithm': algorithm})
    require(row['rcode'] == 0 and row['ad'] is True and row['answers'] == [1, 46]
            and addresses == [inputs['address']]
            and signatures == [{'type_covered': 1, 'algorithm': 15}]
            and ede == [{'code': 0, 'text': ''}],
            'EDNS validation signed answer changed')
    return {
        'provenance': {key: header[key] for key in ('assemblies', 'culture', 'observation_ms')},
        'reply': {key: row[key] for key in ('id', 'phase', 'rcode', 'ad', 'cd', 'answers', 'ede', 'peer_queries')}
                 | {'addresses': addresses, 'signatures': signatures},
        'peer': peer,
    }


def compare(first, second, inputs):
    require(first[0][0]['process'] != second[0][0]['process'],
            'EDNS validation capture reused process')
    a = normalize(first, inputs)
    b = normalize(second, inputs)
    require(same_record(a, b), 'EDNS validation independent observations differ')
    return a


def controls(first, second, inputs):
    bad_query = copy.deepcopy(second)
    packet = bytearray.fromhex(bad_query[0][1][0]['query_hex'])
    del packet[-7:]
    bad_query[0][1][0]['query_hex'] = packet.hex()
    bad_peer = copy.deepcopy(second)
    bad_peer[1][0]['unknown_edns'] = not bad_peer[1][0]['unknown_edns']
    bad_ad = copy.deepcopy(second)
    packet = bytearray.fromhex(bad_ad[0][1][0]['response_hex'])
    packet[3] ^= 0x20
    bad_ad[0][1][0]['response_hex'] = packet.hex()
    for label, fault, message in zip(
        CONTROLS, (bad_query, bad_peer, bad_ad, first),
        ('client request differs', 'peer forwarded client option',
         'header observation differs', 'reused process'), strict=True,
    ):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'EDNS control failed for wrong reason: {label}: {error}')
        else:
            raise ValueError(f'EDNS control accepted: {label}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    require(inputs['case'] == 'S05-FORWARD-002' and len(inputs['trials']) == 1
            and inputs['trials'][0]['scenario'] == 'signed_edns_option'
            and inputs['trials'][0]['validation'] is True
            and inputs['trials'][0]['client_unknown_edns'] == {'code': 65001, 'data_hex': '010203'}
            and inputs['queries'] == [{'phase': 'cold', 'cd': False}],
            'EDNS validation case membership changed')
    captures = []
    for name in ('a', 'b'):
        path = args.run / f'{name}-0'
        captures.append((read_capture(path / 'reference.jsonl'),
                         [json.loads(line) for line in (path / 'peer.jsonl').read_text().splitlines()]))
    result = compare(*captures, inputs)
    controls(*captures, inputs)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-validation-edns-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"Two EDNS validation processes {captures[0][0][0]['process']} and "
          f"{captures[1][0][0]['process']} agreed; {len(CONTROLS)} controls rejected")


if __name__ == '__main__':
    main()
