#!/usr/bin/env python3
"""Compare independent captures of Technitium validating a synthetic DNSSEC chain."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from policy_report_wire import report_text, sections


CONTROLS = (
    'wire AD changed without changing the observation',
    'extended error changed without changing the wire',
    'delegation observation removed from the peer trace',
    'reused process',
)


def peer_matches(peer, trial, inputs, *, question_type=1):
    name = inputs['name'] + '.'
    chain = [(name, question_type)]
    if trial['validation']:
        chain.extend([('.', 48), ('com.', 43), ('com.', 48), ('example.com.', 43),
                      ('example.com.', 48), (name, 43)])
        if trial['scenario'] != 'insecure_delegation':
            chain.append((name, 48))
    require(all(type(row['type']) is int for row in peer)
            and [(row['name'], row['type']) for row in peer] == chain, 'unexpected DNSSEC peer question sequence')
    require(all(row['source'] == '127.0.0.1' and row['rd'] is True
                and row['do'] is row['cd'] is trial['validation'] for row in peer), 'unexpected DNSSEC peer request metadata')


def packet(row, query, offset, inputs, *, allowed_addresses=None, reply_do=True, record_type=1):
    ident = inputs['first_id'] + offset
    require(row['phase'] == query['phase'] and row['id'] == ident, 'unexpected resolver validation phase or identifier')
    question = b''.join(bytes([len(label)]) + label.encode('ascii') for label in inputs['name'].split('.'))
    question += b'\x00' + struct.pack('!HH', record_type, 1)
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0x8000, 0)
    request = struct.pack('!6H', ident, 0x100 | (0x10 if query['cd'] else 0), 1, 0, 0, 1) + question + opt
    require(bytes.fromhex(row['query_hex']) == request, 'resolver validation query differs')

    wire = bytes.fromhex(row['response_hex'])
    answers, authority, additional = sections(wire, answer_owner=inputs['name'])
    wire_id, flags, questions = struct.unpack_from('!HHH', wire)
    require(wire_id == ident and questions == 1 and wire[12:12 + len(question)] == question,
            'resolver validation reply lost its client identifier or question')
    require(flags & 0xFFC0 == 0x8180 and flags & 0xF == row['rcode']
            and bool(flags & 0x20) is row['ad'] and bool(flags & 0x10) is row['cd'] is query['cd'],
            'resolver validation header observation differs from the wire')
    opt_flags = 0x8000 if reply_do else 0
    require(not authority and len(additional) == 1 and additional[0][:2] == (41, opt_flags),
            f'unexpected resolver validation authority or OPT: authority={authority!r} '
            f'additional={additional!r} expected_opt_flags={opt_flags:#06x}')
    opt_data = additional[0][2]
    require(wire[-len(opt_data) - 11:] == struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], opt_flags, len(opt_data)) + opt_data,
            'resolver validation OPT header differs')
    _, ede = report_text((), additional)
    require(ede == row['ede'], 'resolver validation EDE observation differs from the wire')
    require([kind for kind, _, _ in answers] == row['answers'], 'resolver validation answer observations differ from the wire')
    address_type = ipaddress.IPv4Address if record_type == 1 else ipaddress.IPv6Address
    addresses = [str(address_type(body)) for kind, _, body in answers if kind == record_type]
    if allowed_addresses is None:
        allowed_addresses = (inputs['address'],)
    require(len(addresses) <= 1 and all(address in allowed_addresses for address in addresses),
            'unexpected resolver validation answer address')
    # Each process signs with fresh keys. Retain the covered type and algorithm, not signature bytes or clocks.
    signatures = []
    for kind, _, body in answers:
        if kind == 46:
            require(len(body) >= 18 + 1 + 64, 'truncated resolver validation RRSIG')
            covered, algorithm = struct.unpack_from('!HB', body)
            require((covered, algorithm) == (record_type, 15), 'unexpected resolver validation RRSIG metadata')
            signatures.append({'type_covered': covered, 'algorithm': algorithm})
    result = {key: row[key] for key in ('id', 'phase', 'rcode', 'ad', 'cd', 'answers', 'ede', 'peer_queries')} | {
        'addresses': addresses, 'signatures': signatures,
    }
    if not inputs.get('iterative'):
        result['dnssec_ok'] = reply_do
    return result


def same_record(actual, expected):
    # Plain Python equality conflates JSON true with 1 and false with 0.
    return json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


def expected_reply(trial, query, offset, inputs, peer_count):
    """Pinned original behaviour in RESOLVER-VALIDATION.md, independent of the Rust probe."""
    name = inputs['name']
    scenario = trial['scenario']
    enabled = trial['validation']
    cd = query['cd']
    errors = {
        'altered_signature': (6, f'Attack detected! {name} A IN'),
        'wrong_delegation_key': (9, f'Attack detected! No SEP matching the DS found for {name}'),
    }
    bogus = enabled and scenario in errors
    failure = bogus and not cd
    secure = enabled and scenario == 'signed'
    signed = secure or (bogus and cd)
    # A cached validation failure retains both errors, including the peer's EDE 0.
    ede = [{'code': 0, 'text': ''}] if query['phase'] == 'cold' or bogus else []
    if bogus:
        code, text = errors[scenario]
        ede.append({'code': code, 'text': text})
    elif not enabled:
        ede.append({'code': 33, 'text': ''})
    answers = [] if failure else [1]
    if signed:
        answers.append(46)
    result = {
        'id': inputs['first_id'] + offset, 'phase': query['phase'], 'cd': cd, 'ad': secure,
        'rcode': 2 if failure else 0, 'answers': answers,
        'addresses': [] if failure else [inputs['address']],
        'signatures': [{'type_covered': 1, 'algorithm': 15}] if signed else [],
        'ede': ede, 'peer_queries': peer_count,
    }
    if not inputs.get('iterative'):
        result['dnssec_ok'] = True
    return result


def validate_trials(trials, inputs):
    require([(r['scenario'], r['validation']) for r in inputs['trials']] == [
        ('signed', True), ('altered_signature', True), ('wrong_delegation_key', True),
        ('insecure_delegation', True), ('altered_signature', False),
    ] and [(q['phase'], q['cd']) for q in inputs['queries']] == [
        ('cold', False), ('warm', False), ('checking_disabled', True),
    ], 'unexpected resolver validation matrix')
    require(len(trials) == len(inputs['trials']), 'missing or unexpected resolver validation trial')
    for trial, expected in zip(trials, inputs['trials'], strict=True):
        require(trial['scenario'] == expected['scenario'] and trial['validation'] is expected['validation'],
                'unexpected resolver validation trial identity')
        peer_matches(trial['peer'], expected, inputs)
        rows = trial['replies']
        require(len(rows) == len(inputs['queries']), 'missing or unexpected resolver validation phase')
        for offset, (row, query) in enumerate(zip(rows, inputs['queries'], strict=True)):
            verdict = expected_reply(expected, query, offset, inputs, len(trial['peer']))
            require(same_record(row, verdict),
                    f"validation verdict differs: {expected['scenario']} validation={expected['validation']} {query['phase']}")


def compare(first, second, inputs, *, validator=validate_trials):
    runs = []
    processes = set()
    provenance = None
    for captures in (first, second):
        trials = []
        for (header, rows), peer in captures:
            process = header['process']
            require(type(process) is int and process > 0 and process not in processes,
                    'capture did not use independent processes')
            processes.add(process)
            observed = {key: header[key] for key in ('culture', 'observation_ms', 'assemblies')}
            if provenance is None:
                provenance = observed
            require(observed == provenance and observed['culture'] == 'en-US'
                    and observed['observation_ms'] == inputs['observation_ms'], 'resolver validation provenance drift')
            require(len(rows) == len(inputs['queries']), 'missing or unexpected resolver validation DNS packet')
            replies = [packet(row, query, offset, inputs,
                              reply_do=not inputs.get('iterative') or header['validation'])
                       for offset, (row, query) in enumerate(zip(rows, inputs['queries'], strict=True))]
            trials.append({'scenario': header['scenario'], 'validation': header['validation'],
                           'replies': replies, 'peer': peer})
        validator(trials, inputs)
        runs.append(trials)
    require(runs[0] == runs[1], 'original resolver validation observations differ')
    return {'provenance': provenance, 'trials': runs[0]}


def negative_controls(first, second, inputs, *, validator=validate_trials):
    bad_ad = copy.deepcopy(second)
    row = bad_ad[0][0][1][0]
    wire = bytearray.fromhex(row['response_hex'])
    wire[3] ^= 0x20
    row['response_hex'] = wire.hex()
    bad_ede = copy.deepcopy(second)
    bad_ede[1][0][1][0]['ede'][-1]['code'] ^= 1
    bad_peer = copy.deepcopy(second)
    del bad_peer[0][1][1]
    for label, fault, message in zip(CONTROLS, (bad_ad, bad_ede, bad_peer, first),
            ('header observation differs', 'EDE observation differs', 'peer question sequence', 'independent processes'), strict=True):
        try:
            compare(first, fault, inputs, validator=validator)
        except ValueError as error:
            require(message in str(error), f'control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'negative control accepted: {label}')


def read_trials(directory, inputs):
    runs = []
    for capture in ('a', 'b'):
        trials = []
        for index in range(len(inputs['trials'])):
            path = directory / f'{capture}-{index}'
            peer = [json.loads(line) for line in (path / 'peer.jsonl').read_text().splitlines()]
            trials.append((read_capture(path / 'reference.jsonl'), peer))
        runs.append(trials)
    return runs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    runs = read_trials(args.run, inputs)
    result = compare(*runs, inputs)
    negative_controls(*runs, inputs)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-validation-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    for capture, trials in zip(('a', 'b'), runs, strict=True):
        print(f"Capture {capture} server processes: {', '.join(str(header['process']) for (header, _), _ in trials)}")
    print(f"{len(result['trials'])} validation trials agreed; {len(CONTROLS)} negative controls rejected")


if __name__ == '__main__':
    main()
