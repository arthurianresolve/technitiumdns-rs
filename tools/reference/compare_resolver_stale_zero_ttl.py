#!/usr/bin/env python3
"""Compare a pinned TTL-zero refresh with its stale predecessor and next lookup."""

import argparse
import copy
import hashlib
import json
from pathlib import Path

from compare_policy_lists import read_capture, require
from compare_resolver_stale import packets


ROOT = Path(__file__).resolve().parents[2]
EXPECTED_INPUTS = {
    'name': 'zero-ttl.lab.example.com',
    'negative_zone': 'lab.example.com',
    'old_address': '192.0.2.1',
    'new_address': '192.0.2.2',
    'third_address': '192.0.2.3',
    'prime_ttl': 1,
    'refresh_ttl': 0,
    'next_ttl': 60,
    'stale_answer_ttl': 30,
    'expiry_reset_ttl': 10,
    'stale_window': 20,
    'short_stale_window': 1,
    'refresh_wait_ms': 600,
    'client_timeout_ms': 2500,
    'forwarder_timeout_ms': 4000,
    'quiet_window_ms': 100,
    'udp_limit': 1232,
    'first_id': 32700,
    'scenarios': [{'case': 'S05-CACHE-ADMISSION-002',
                   'name': 'zero_ttl_positive_refresh', 'prime': 'positive',
                   'refresh': 'positive', 'release': 'on_request'}],
}
CONTROLS = [
    'changed first client answer', 'changed next client answer',
    'missing next peer request', 'changed retained zero-TTL stale state',
    'changed peer refresh', 'changed loaded assembly digest',
    'out-of-bound client timing', 'changed reply-release order', 'reused process',
]


def header_check(header, inputs):
    require(header['culture'] == 'en-US' and header['runtime'] == '10.0.16'
            and header['quiet_window_ms'] == inputs['quiet_window_ms']
            and header['path'] == 'DnsServer UDP/Forwarder'
            and header['case_id'] == 'S05-CACHE-ADMISSION-002',
            'TTL-zero provenance differs')
    assemblies = header['assemblies']
    names = [item['identity'].split(',')[0] for item in assemblies]
    require(len(assemblies) == 3 and set(names) ==
            {'DnsServerCore', 'TechnitiumLibrary.Net', 'DnsServerCore.ApplicationCommon'},
            'TTL-zero assembly identities differ')
    build = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_text())
    core = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_text())
    expected_hashes = dict(build['build_sha256'])
    expected_hashes['DnsServerCore.ApplicationCommon'] = next(
        item['sha256'] for item in core['provenance']['assemblies']
        if item['identity'].startswith('DnsServerCore.ApplicationCommon, '))
    require(all(item['sha256'] == expected_hashes[item['identity'].split(',')[0]]
                for item in assemblies), 'TTL-zero loaded assembly digest differs')


def answer(address, ttl, ident=None):
    result = {'rcode': 0, 'records': [
        {'type': 1, 'ttl': ttl, 'address': address, 'serial': None}], 'ede': []}
    return {'id': ident, **result} if ident is not None else result


def cached(address, ttl, original_ttl, stale=False):
    return {'rcode': 0, 'records': [{
        'type': 1, 'ttl': ttl, 'original_ttl': original_ttl,
        'stale': stale, 'expiry_reset': False, 'address': address,
        'serial': None, 'proof': 'Disabled',
    }], 'ede': [3] if stale else []}


def expected_row(inputs):
    ident = inputs['first_id']
    old, new, third = (inputs[field] for field in
                       ('old_address', 'new_address', 'third_address'))
    stale_old = cached(old, 30, 1, True)
    return {
        'case': 'S05-CACHE-ADMISSION-002', 'scenario': 'zero_ttl_positive_refresh',
        'prime': answer(old, 1, ident), 'primed': cached(old, 1, 1),
        'expired': stale_old, 'before': stale_old,
        'first': answer(new, 30, ident + 1), 'published': None,
        'stale_after_refresh': cached(new, 30, 0, True),
        'next': answer(third, 60, ident + 2),
        'peer': [{'source': '127.0.0.1', **reply} for reply in
                 (answer(old, 1), answer(new, 0), answer(third, 60))],
        'reply_before_release': False, 'next_peer_queries': 1,
    }


def trial_check(row, inputs):
    require(inputs == EXPECTED_INPUTS, 'TTL-zero input membership differs')
    require(set(row) == set(expected_row(inputs)) and
            type(row['next_peer_queries']) is int and
            row['reply_before_release'] is False,
            'TTL-zero observation fields or release order differ')
    normalized = dict(row)
    for offset, phase in enumerate(('prime', 'first', 'next')):
        exchange = row[phase]
        require(type(exchange['elapsed_ms']) is int and
                0 <= exchange['elapsed_ms'] < inputs['client_timeout_ms'],
                f'TTL-zero {phase} elapsed time differs')
        normalized[phase] = packets(exchange, inputs['first_id'] + offset, inputs)
    require(row['first']['elapsed_ms'] < inputs['refresh_wait_ms'],
            'TTL-zero first reply missed the immediate refresh window')
    normalized['peer'] = [
        {'source': item['source'], **packets(item, None, inputs)} for item in row['peer']]
    expected = expected_row(inputs)
    for field in expected:
        require(normalized[field] == expected[field], f'TTL-zero {field} differs')
    return normalized


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int
            and left['process'] > 0 and right['process'] > 0
            and left['process'] != right['process'],
            'TTL-zero captures reused a process')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    header_check(provenance, inputs)
    header_check(other, inputs)
    require(provenance == other, 'TTL-zero provenance differs between processes')
    require(len(first_rows) == len(second_rows) == 1,
            'TTL-zero trial membership differs')
    result = trial_check(first_rows[0], inputs)
    require(trial_check(second_rows[0], inputs) == result,
            'TTL-zero independent observations differ')
    return {'provenance': provenance, 'trial': result,
            'comparison': {'client_replies': 3, 'peer_requests': 3,
                           'next_peer_requests': 1}}


def negative_controls(first, second, inputs):
    changes = []
    changed_first = copy.deepcopy(second)
    wire = changed_first[1][0]['first']['response_hex']
    require(wire.count('c0000202') == 1, 'first answer control missing marker')
    changed_first[1][0]['first']['response_hex'] = wire.replace('c0000202', 'c0000201')
    changes.append((changed_first, 'first differs'))
    changed_next = copy.deepcopy(second)
    wire = changed_next[1][0]['next']['response_hex']
    require(wire.count('c0000203') == 1, 'next answer control missing marker')
    changed_next[1][0]['next']['response_hex'] = wire.replace('c0000203', 'c0000201')
    changes.append((changed_next, 'next differs'))
    no_next_peer = copy.deepcopy(second)
    no_next_peer[1][0]['next_peer_queries'] = 0
    changes.append((no_next_peer, 'next_peer_queries differs'))
    altered_stale = copy.deepcopy(second)
    altered_stale[1][0]['stale_after_refresh']['records'][0]['original_ttl'] = 1
    changes.append((altered_stale, 'stale_after_refresh differs'))
    changed_peer = copy.deepcopy(second)
    wire = changed_peer[1][0]['peer'][1]['response_hex']
    require(wire.count('c0000202') == 1, 'peer answer control missing marker')
    changed_peer[1][0]['peer'][1]['response_hex'] = wire.replace('c0000202', 'c0000201')
    changes.append((changed_peer, 'peer differs'))
    bad_digest = copy.deepcopy(second)
    bad_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    changes.append((bad_digest, 'loaded assembly digest differs'))
    bad_timing = copy.deepcopy(second)
    bad_timing[1][0]['first']['elapsed_ms'] = inputs['client_timeout_ms']
    changes.append((bad_timing, 'first elapsed time differs'))
    bad_order = copy.deepcopy(second)
    bad_order[1][0]['reply_before_release'] = True
    changes.append((bad_order, 'release order'))
    for label, (fault, reason) in zip(CONTROLS[:-1], changes, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(reason in str(error), f'{label} failed for wrong reason: {error}')
        else:
            raise ValueError(f'TTL-zero negative control accepted: {label}')
    try:
        compare(first, first, inputs)
    except ValueError as error:
        require('reused a process' in str(error),
                'reused-process control failed for wrong reason')
    else:
        raise ValueError('TTL-zero reused-process control accepted')


def validate_reference(report, inputs, input_bytes):
    require(inputs == EXPECTED_INPUTS and
            report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest() and
            report['controls_rejected'] == CONTROLS and
            report['comparison'] == {'client_replies': 3, 'peer_requests': 3,
                                     'next_peer_requests': 1} and
            report['trial'] == expected_row(inputs),
            'stored TTL-zero reference or controls differ')
    header_check(report['provenance'], inputs)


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
    (args.run / 'resolver-stale-zero-ttl-comparison.json').write_text(
        json.dumps(report, indent=2) + '\n')
    print(f"TTL-zero refresh matched processes {first[0]['process']} and "
          f"{second[0]['process']}; {len(CONTROLS)} controls rejected")


if __name__ == '__main__':
    main()
