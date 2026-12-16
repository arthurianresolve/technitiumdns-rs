#!/usr/bin/env python3
"""Compare independent captures of Technitium recursive client replies."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from policy_report_wire import read_name, record_sections, report_text


CONTROLS = (
    'wire AD changed without changing the observation',
    'extended error changed without changing the wire',
    'missing case',
    'reused process',
)


def record_value(wire, record):
    """Compare DNS names semantically even when a sender changes compression."""
    if record.kind in (2, 5, 6):
        target, offset = read_name(wire, record.offset)
        end = record.offset + len(record.data)
        if record.kind == 6:
            mailbox, offset = read_name(wire, offset)
            require(offset + 20 == end, 'unexpected SOA data length')
            return (target, mailbox, *struct.unpack_from('!5I', wire, offset))
        require(offset == end, 'unexpected name data length')
        return target
    return record.data


def fixture_sections(scenario, query, inputs):
    """Observable records from the synthetic ResolverReply fixture, including its legacy AD policy."""
    result = scenario.get('unchecked', scenario['checked']) if query['cd'] else scenario['checked']
    name, ttl = inputs['name'], inputs['ttl']
    zone = 'example.com'
    shape = result['shape']
    signatures = query['do'] and scenario['global_dnssec']

    def signature(owner, covered):
        header = struct.pack('!HBBIIIH', covered, 15, owner.count('.') + 1, ttl, 2000000000, 1700000000, 12345)
        return owner, 46, header + b'\x07example\x03com\x00' + bytes(64)

    answers, authority = [], []
    if shape in ('address', 'signed-address', 'mixed-chain', 'mixed-authority'):
        owner = name
        if shape == 'mixed-chain':
            owner = 'target.' + name
            answers.append((name, 5, owner))
        answers.append((owner, 1, ipaddress.IPv4Address(inputs['address']).packed))
        if signatures and shape in ('signed-address', 'mixed-authority'):
            answers.append(signature(name, 1))
        if shape == 'mixed-authority':
            authority.append((zone, 2, 'ns.' + zone))
    elif shape == 'signed-denial':
        authority.append((zone, 6, ('ns.' + zone, 'hostmaster.' + zone, 1, 60, 60, 600, ttl)))
        if signatures:
            authority.append(signature(zone, 6))
    else:
        require(shape == 'empty', 'unknown resolver reply fixture')
    rcode = {'NoError': 0, 'NxDomain': 3, 'ServerFailure': 2, 'Refused': 2}[result['rcode']]
    ad = result['proof'] == 'Secure' and shape != 'mixed-chain'
    ede = result.get('ede', []) if query['edns'] else []
    return answers, authority, (rcode, ad, signatures, ede)


def packets_match(rows, inputs):
    cases = [(scenario, query) for scenario in inputs['scenarios'] for query in inputs['queries']]
    expected = [(inputs['first_id'] + offset, scenario['name'], query['name']) for offset, (scenario, query) in enumerate(cases)]
    require([(r['id'], r['scenario'], r['query']) for r in rows] == expected,
            'missing, repeated or unexpected resolver reply case')
    question = b''.join(bytes([len(label)]) + label.encode('ascii') for label in inputs['name'].split('.'))
    question += b'\x00' + struct.pack('!HH', 1, 1)
    for row, (scenario, query) in zip(rows, cases, strict=True):
        opt_flags = 0x8000 if query['do'] else 0
        flags = 0x100 | (0x20 if query['ad'] else 0) | (0x10 if query['cd'] else 0)
        opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], opt_flags, 0) if query['edns'] else b''
        request = struct.pack('!6H', row['id'], flags, 1, 0, 0, int(query['edns'])) + question + opt
        require(bytes.fromhex(row['query_hex']) == request, 'resolver reply fixture query differs')
        wire = bytes.fromhex(row['response_hex'])
        answers, authority, extras = record_sections(wire)
        additional = [(r.kind, r.ttl, r.data) for r in extras]
        ident, flags, questions = struct.unpack_from('!HHH', wire)
        require(ident == row['id'] and questions == 1 and wire[12:12 + len(question)] == question,
                'resolver reply lost its client identifier or question')
        require(flags & 0xFF80 == 0x8180 and flags & 0x40 == 0,
                'unexpected resolver reply header flags')
        require(type(row['rcode']) is int and flags & 0xF == row['rcode']
                and bool(flags & 0x20) is row['ad'] and bool(flags & 0x10) is row['cd'] is query['cd'],
                'resolver reply header observations differ from the wire')
        require([r.kind for r in answers] == row['answers'] and [r.kind for r in authority] == row['authority'],
                'resolver reply section observations differ from the wire')
        wanted, wanted_authority, verdict = fixture_sections(scenario, query, inputs)
        for actual, expected_records in ((answers, wanted), (authority, wanted_authority)):
            require(all(r.dns_class == 1 and r.ttl == inputs['ttl'] for r in actual)
                    and [(r.owner, r.kind, record_value(wire, r)) for r in actual] == expected_records,
                    f"resolver reply owner, class, TTL or data differs for {row['scenario']}/{row['query']}")
        require(len(additional) == int(query['edns']), 'unexpected resolver reply additional section')
        if additional:
            kind, ttl, body = additional[0]
            require(kind == 41 and len(wire) >= 11 + len(body), 'resolver reply OPT is malformed')
            root, opt_kind, payload, wire_ttl, length = struct.unpack_from('!BHHIH', wire, len(wire) - len(body) - 11)
            require((root, opt_kind, wire_ttl, length) == (0, 41, ttl, len(body)) and payload == inputs['udp_limit'],
                    'resolver reply OPT header differs')
            require(type(row['udp_payload']) is int and row['udp_payload'] == payload
                    and bool(ttl & 0x8000) is row['dnssec_ok'], 'resolver reply OPT observation differs from the wire')
            _, extended_errors = report_text((), additional)
            require(extended_errors == row['ede'], 'resolver reply EDE observation differs from the wire')
            require(ttl == (0x8000 if verdict[2] else 0), 'unexpected resolver reply OPT flags')
        else:
            require(row['udp_payload'] is None and row['dnssec_ok'] is False and row['ede'] == [],
                    'resolver reply reports EDNS fields without OPT')
        require((row['rcode'], row['ad'], row['dnssec_ok'], row['ede']) == verdict,
                'resolver reply outcome differs from the original scenario')


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int and left['process'] != right['process'],
            'capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    require(provenance == {key: value for key, value in right.items() if key != 'process'}, 'process provenance drift')
    require(provenance['observation_ms'] == 50 and provenance['culture'] == 'en-US'
            and provenance['peer_observer_control'] is True and type(provenance['peer_queries']) is int
            and provenance['peer_queries'] == 0, 'missing recursive reply peer observation')
    packets_match(first_rows, inputs)
    packets_match(second_rows, inputs)
    require(first_rows == second_rows, 'original resolver reply observations differ')
    return {'provenance': provenance, 'packets': first_rows}


def negative_controls(first, second, inputs):
    wire = copy.deepcopy(second)
    response = bytearray.fromhex(wire[1][0]['response_hex'])
    response[3] ^= 0x20
    wire[1][0]['response_hex'] = response.hex()
    wrong_ede = copy.deepcopy(second)
    next(row for row in wrong_ede[1] if row['ede'])['ede'][0]['code'] ^= 1
    missing = (second[0], second[1][:-1])
    for label, fault, message in zip(CONTROLS, (wire, wrong_ede, missing, first),
            ('header observations differ', 'EDE observation differs', 'unexpected resolver reply case', 'independent processes'),
            strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'negative control accepted: {label}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f'reference-{capture}.jsonl') for capture in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    result = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-reply-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"{len(result['packets'])} recursive reply cases matched in processes {first[0]['process']} and {second[0]['process']}")


if __name__ == '__main__':
    main()
