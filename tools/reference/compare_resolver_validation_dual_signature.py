#!/usr/bin/env python3
"""Compare independent original-server DNSSEC replies with two valid RRSIGs."""

import argparse
import copy
import hashlib
import json
from pathlib import Path

from compare import ROOT
from compare_policy_lists import read_capture, require
from compare_resolver_validation import packet, peer_matches, same_record
from policy_report_wire import record_sections


CONTROLS = (
    'wire AD changed',
    'second RRSIG observation removed',
    'RRSIG algorithm changed on wire',
    'delegation peer observation removed',
    'loaded assembly digest changed',
    'reused process',
)


def expected_assemblies(inputs):
    pins = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_text())['build_sha256']
    core = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_text())['provenance']['assemblies']
    common = next(row['sha256'] for row in core
                  if row['identity'].startswith('DnsServerCore.ApplicationCommon, '))
    return {'DnsServerCore': pins['DnsServerCore'],
            'TechnitiumLibrary.Net': pins['TechnitiumLibrary.Net'],
            'DnsServerCore.ApplicationCommon': common,
            'BouncyCastle.Cryptography': inputs['bouncy_castle_sha256']}


def normalize(capture, inputs):
    (header, rows), peer = capture
    trial = inputs['trials'][0]
    require(header['scenario'] == trial['scenario'] and header['validation'] is True
            and header['culture'] == 'en-US'
            and header['observation_ms'] == inputs['observation_ms']
            and type(header['process']) is int and header['process'] > 0
            and len(rows) == 1, 'dual-signature validation capture identity changed')
    loaded = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in header['assemblies']}
    expected = expected_assemblies(inputs)
    require(len(header['assemblies']) == 4 and loaded == expected,
            'dual-signature loaded assembly digest differs')
    peer_matches(peer, {'validation': True, 'scenario': 'signed'}, inputs)
    row = rows[0]
    reply = packet(row, inputs['queries'][0], 0, inputs)
    require(reply == {
        'id': inputs['first_id'], 'phase': 'cold', 'rcode': 0, 'ad': True, 'cd': False,
        'answers': [1, 46, 46], 'ede': [{'code': 0, 'text': ''}], 'peer_queries': 8,
        'addresses': [inputs['address']],
        'signatures': [{'type_covered': 1, 'algorithm': 15}] * 2,
    } and row['peer_queries'] == len(peer), 'dual-signature original reply changed')
    answers, authority, additional = record_sections(bytes.fromhex(row['response_hex']))
    require(not authority and len(additional) == 1, 'dual-signature response sections changed')
    signatures = [record.data for record in answers if record.kind == 46]
    require(len(signatures) == 2 and signatures[0] != signatures[1]
            and all(len(signature) >= 18 + 1 + 64 for signature in signatures),
            'dual-signature response did not contain two distinct signatures')
    return {
        'provenance': {key: header[key] for key in ('assemblies', 'culture', 'observation_ms')},
        'reply': reply,
        'signatures_distinct': True,
        'peer': peer,
    }


def compare(first, second, inputs):
    require(first[0][0]['process'] != second[0][0]['process'],
            'dual-signature capture reused process')
    a = normalize(first, inputs)
    b = normalize(second, inputs)
    require(same_record(a, b), 'dual-signature independent observations differ')
    return a


def controls(first, second, inputs):
    faults = []
    bad_ad = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_ad[0][1][0]['response_hex'])
    wire[3] ^= 0x20
    bad_ad[0][1][0]['response_hex'] = wire.hex()
    faults.append((bad_ad, 'header observation differs'))

    bad_count = copy.deepcopy(second)
    bad_count[0][1][0]['answers'].pop()
    faults.append((bad_count, 'answer observations differ'))

    bad_signature = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_signature[0][1][0]['response_hex'])
    first_signature = next(record for record in record_sections(wire)[0] if record.kind == 46)
    wire[first_signature.offset + 2] ^= 1
    bad_signature[0][1][0]['response_hex'] = wire.hex()
    faults.append((bad_signature, 'RRSIG metadata'))

    bad_peer = copy.deepcopy(second)
    del bad_peer[1][2]
    faults.append((bad_peer, 'peer question sequence'))

    bad_digest = copy.deepcopy(second)
    bad_digest[0][0]['assemblies'][0]['sha256'] = '0' * 64
    faults.append((bad_digest, 'loaded assembly digest differs'))

    for label, (fault, message) in zip(CONTROLS, [*faults, (first, 'reused process')], strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'dual-signature control failed for wrong reason: {label}: {error}')
        else:
            raise ValueError(f'dual-signature control accepted: {label}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    require(inputs['case'] == 'S05-VAL-SIG-PROOF-001'
            and inputs['trials'] == [{'scenario': 'signed_dual_signature', 'validation': True}]
            and inputs['queries'] == [{'phase': 'cold', 'cd': False}],
            'dual-signature case membership changed')
    captures = []
    for name in 'ab':
        path = args.run / f'{name}-0'
        captures.append((read_capture(path / 'reference.jsonl'),
                         [json.loads(line) for line in (path / 'peer.jsonl').read_text().splitlines()]))
    result = compare(*captures, inputs)
    controls(*captures, inputs)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-validation-dual-signature-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"Two dual-signature processes {captures[0][0][0]['process']} and "
          f"{captures[1][0][0]['process']} agreed; {len(CONTROLS)} controls rejected")


if __name__ == '__main__':
    main()
