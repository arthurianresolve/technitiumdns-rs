#!/usr/bin/env python3
"""Compare pinned DNSSEC validation replies for clients without EDNS."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_validation import peer_matches, same_record
from policy_report_wire import sections


SCENARIOS = ('signed', 'altered_signature', 'wrong_delegation_key', 'insecure_delegation')
CONTROLS = ('wire AD changed', 'delegation peer observation removed',
            'client EDNS changed', 'reused process')


def normalize(capture, trial, inputs):
    (header, rows), peer = capture
    require(header['scenario'] == trial['scenario'] and header['validation'] is True
            and header['culture'] == 'en-US'
            and header['observation_ms'] == inputs['observation_ms']
            and type(header['process']) is int and header['process'] > 0
            and len(rows) == 1, 'no-EDNS validation capture identity changed')
    peer_matches(peer, trial, inputs)
    row = rows[0]
    ident = inputs['first_id']
    question = b''.join(bytes([len(label)]) + label.encode('ascii')
                        for label in inputs['name'].split('.')) + b'\x00' + struct.pack('!HH', 1, 1)
    request = struct.pack('!6H', ident, 0x100, 1, 0, 0, 0) + question
    require(row['phase'] == 'cold_no_edns' and row['id'] == ident and row['cd'] is False
            and row['peer_queries'] == len(peer)
            and bytes.fromhex(row['query_hex']) == request,
            'no-EDNS validation client request differs')

    wire = bytes.fromhex(row['response_hex'])
    answers, authority, additional = sections(wire, answer_owner=inputs['name'])
    wire_id, flags, questions = struct.unpack_from('!HHH', wire)
    require(wire_id == ident and questions == 1 and wire[12:12 + len(question)] == question
            and flags & 0xFFC0 == 0x8180 and flags & 0xF == row['rcode']
            and bool(flags & 0x20) is row['ad'] and bool(flags & 0x10) is row['cd'],
            'no-EDNS validation reply header differs from observation')
    require(not authority and not additional and row['ede'] is None
            and [kind for kind, _, _ in answers] == row['answers'],
            'no-EDNS validation reply records differ from wire')
    addresses = [str(ipaddress.IPv4Address(body)) for kind, _, body in answers if kind == 1]
    require(all(address == inputs['address'] for address in addresses) and len(addresses) <= 1,
            'no-EDNS validation answer address differs')
    normalized_reply = {
        **{key: row[key] for key in ('id', 'phase', 'rcode', 'ad', 'cd', 'answers', 'ede', 'peer_queries')},
        'addresses': addresses, 'signatures': [], 'dnssec_ok': False,
    }
    scenario = trial['scenario']
    bogus = scenario in ('altered_signature', 'wrong_delegation_key')
    expected_reply = {
        'id': ident, 'phase': 'cold_no_edns', 'rcode': 2 if bogus else 0,
        'ad': scenario == 'signed', 'cd': False,
        'answers': [] if bogus else [1], 'ede': None,
        'peer_queries': 7 if scenario == 'insecure_delegation' else 8,
        'addresses': [] if bogus else [inputs['address']],
        'signatures': [], 'dnssec_ok': False,
    }
    require(same_record(normalized_reply, expected_reply),
            f'no-EDNS validation result changed: {scenario}')
    return {
        'scenario': trial['scenario'],
        'reply': normalized_reply,
        'peer': peer,
        'provenance': {key: header[key] for key in ('assemblies', 'culture', 'observation_ms')},
    }


def compare(first, second, inputs):
    processes = [capture[0][0]['process'] for run in (first, second) for capture in run]
    require(len(set(processes)) == len(processes), 'no-EDNS validation reused process')
    results = []
    for run in (first, second):
        results.append([normalize(capture, trial, inputs)
                        for capture, trial in zip(run, inputs['trials'], strict=True)])
    require(same_record(results[0], results[1]), 'no-EDNS independent observations differ')
    return results[0]


def negative_controls(first, second, inputs):
    bad_ad = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_ad[0][0][1][0]['response_hex'])
    wire[3] ^= 0x20
    bad_ad[0][0][1][0]['response_hex'] = wire.hex()
    bad_peer = copy.deepcopy(second)
    del bad_peer[0][1][1]
    bad_edns = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_edns[0][0][1][0]['query_hex'])
    wire[11] ^= 1
    bad_edns[0][0][1][0]['query_hex'] = wire.hex()
    for label, fault, message in zip(
        CONTROLS, (bad_ad, bad_peer, bad_edns, first),
        ('header differs', 'peer question sequence', 'client request differs', 'reused process'),
        strict=True,
    ):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'no-EDNS control failed for wrong reason: {label}: {error}')
        else:
            raise ValueError(f'no-EDNS control accepted: {label}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    require(inputs['case'] == 'S05-FORWARD-002'
            and [(trial['scenario'], trial['validation']) for trial in inputs['trials']]
            == [(scenario, True) for scenario in SCENARIOS]
            and inputs['queries'] == [{'phase': 'cold_no_edns', 'cd': False, 'edns': False}],
            'no-EDNS validation case membership changed')
    runs = []
    for run in ('a', 'b'):
        captures = []
        for index in range(len(inputs['trials'])):
            path = args.run / f'{run}-{index}'
            captures.append((read_capture(path / 'reference.jsonl'),
                             [json.loads(line) for line in (path / 'peer.jsonl').read_text().splitlines()]))
        runs.append(captures)
    result = compare(*runs, inputs)
    negative_controls(*runs, inputs)
    provenance = result[0].pop('provenance')
    require(all(trial.pop('provenance') == provenance for trial in result[1:]),
            'no-DO validation assembly provenance varied')
    report = {'provenance': provenance, 'trials': result,
              'input_sha256': hashlib.sha256(input_bytes).hexdigest(),
              'controls_rejected': list(CONTROLS)}
    (args.run / 'resolver-validation-no-edns-comparison.json').write_text(
        json.dumps(report, indent=2) + '\n')
    print(f"Two no-EDNS captures agreed across {len(result)} scenarios; "
          f"{len(CONTROLS)} controls rejected")


if __name__ == '__main__':
    main()
