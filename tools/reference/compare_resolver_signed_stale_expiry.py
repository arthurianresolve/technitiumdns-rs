#!/usr/bin/env python3
"""Compare original-server signed stale replies after RRSIG expiry."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct

from compare_policy_lists import require
from compare_resolver_signed_stale import cache_state, normalize
from compare_resolver_validation import peer_matches, read_trials
from policy_report_wire import sections


CONTROLS = (
    'accepted an unexpired initial RRSIG',
    'accepted a stale reply without AD',
    'accepted a changed stale RRSIG',
    'accepted a missing refresh request',
    'accepted a reused process',
)


def signature_expiration(reply):
    answers, _, _ = sections(bytes.fromhex(reply['response_hex']))
    require(len(answers) == 2 and answers[1][0] == 46 and len(answers[1][2]) >= 18,
            'missing initial RRSIG')
    return struct.unpack_from('!I', answers[1][2], 8)[0]


def validate_normalized(normalized, inputs):
    require(normalized['case'] == 'S05-STALE-002' and normalized['validation'] is True and
            normalized['reply_before_release'] is True and normalized['wait_outcome'] == 'elapsed',
            'signed expiry original did not serve stale before release')
    require(normalized['primed'] == cache_state(inputs, 'address', 'prime_ttl', 'prime_ttl') and
            normalized['expired'] == cache_state(inputs, 'address', 'stale_answer_ttl', 'prime_ttl', stale=True) and
            normalized['published'] == cache_state(inputs, 'replacement_address', 'replacement_ttl', 'replacement_ttl'),
            'signed expiry cache state differs')
    replies = normalized['replies']
    require(len(replies) == 4, 'missing signed expiry reply')
    for index, (reply, query) in enumerate(zip(replies, inputs['queries'], strict=True)):
        old = index < 2
        require(reply['id'] == inputs['first_id'] + index and reply['phase'] == query['phase'] and
                reply['rcode'] == 0 and reply['ad'] is True and reply['cd'] is query['cd'] and
                reply['dnssec_ok'] is True and reply['answers'] == [1, 46] and
                reply['addresses'] == [inputs['address' if old else 'replacement_address']] and
                reply['ttl'] == inputs['prime_ttl' if index == 0 else
                                       'stale_answer_ttl' if index == 1 else 'replacement_ttl'] and
                reply['signature'] == {'type_covered': 1, 'algorithm': 15,
                                       'original_ttl': inputs['prime_ttl' if old else 'replacement_ttl'],
                                       'generation': 'prime' if old else 'replacement'} and
                reply['ede'] == ([{'code': 3, 'text': inputs['name'] + ' RRSIG IN'}] if index == 1 else []) and
                reply['peer_queries'] == (8 if index == 0 else 9),
                'signed expiry reply or peer count differs')
    peer = normalized['peer']
    require(len(peer) == 9, 'signed expiry capture accepted a missing refresh request')
    peer_matches(peer[:-1], {'scenario': 'signed', 'validation': True}, inputs)
    require(peer[0].get('leaf') == 'prime' and peer[-1] == (peer[0] | {'leaf': 'refresh'}),
            'signed expiry peer request differs')


def compare(first, second, inputs):
    require(len(inputs['trials']) == 1 and inputs['trials'][0] == {
        'case': 'S05-STALE-002', 'scenario': 'stale_signature_expiry',
        'validation': True, 'release': 'after_probe', 'refresh': 'secure',
    }, 'unexpected signed expiry input')
    require(inputs['wait_before_refresh_ms'] > 10000 and
            inputs['refresh_wait_ms'] < inputs['probe_after_ms'] < inputs['client_timeout_ms'],
            'signed expiry timing does not cover the held refresh')
    processes = set()
    runs = []
    provenance = None
    margins = []
    for captures in (first, second):
        require(len(captures) == 1, 'missing signed expiry trial')
        (header, raw), peer = captures[0]
        process = header['process']
        require(type(process) is int and process > 0 and process not in processes,
                'signed expiry capture reused process')
        processes.add(process)
        observed = {key: header[key] for key in ('culture', 'observation_ms', 'assemblies')}
        if provenance is None:
            provenance = observed
        require(observed == provenance and observed['culture'] == 'en-US' and
                observed['observation_ms'] == inputs['observation_ms'], 'signed expiry provenance drift')
        require(len(raw) == 1, 'missing signed expiry raw observation')
        row = raw[0]
        expiration = signature_expiration(row['replies'][0])
        require(type(row['first_query_unix']) is int and row['first_query_unix'] > expiration,
                'signed expiry capture accepted an unexpired initial RRSIG')
        margins.append(row['first_query_unix'] - expiration)
        require(signature_expiration(row['replies'][1]) == expiration,
                'signed expiry stale reply changed the original RRSIG expiry')
        normalized = normalize(header, raw, peer, inputs)
        validate_normalized(normalized, inputs)
        runs.append(normalized)
    require(runs[0] == runs[1], 'signed expiry independent observations differ')
    return {'provenance': provenance, 'processes': sorted(processes),
            'expiry_margins_seconds': margins, 'trials': [runs[0]]}


def negative_controls(first, second, inputs):
    faults = []
    unexpired = copy.deepcopy(second)
    raw = unexpired[0][0][1][0]
    raw['first_query_unix'] = signature_expiration(raw['replies'][0])
    faults.append(unexpired)
    missing_ad = copy.deepcopy(second)
    reply = missing_ad[0][0][1][0]['replies'][1]
    wire = bytearray.fromhex(reply['response_hex'])
    wire[3] ^= 0x20
    reply['response_hex'] = wire.hex()
    reply['ad'] = False
    faults.append(missing_ad)
    changed_signature = copy.deepcopy(second)
    reply = changed_signature[0][0][1][0]['replies'][1]
    wire = bytearray.fromhex(reply['response_hex'])
    # The fixture has exactly one OPT record after the two answers.
    _, _, additional = sections(wire)
    wire[-len(additional[0][2]) - 13] ^= 1
    reply['response_hex'] = wire.hex()
    faults.append(changed_signature)
    missing_peer = copy.deepcopy(second)
    missing_peer[0][1].pop()
    faults.append(missing_peer)
    faults.append(first)
    expected_errors = ('unexpired initial RRSIG', 'reply or peer count differs',
                       'reply or peer count differs', 'missing refresh request', 'reused process')
    for label, fault, expected in zip(CONTROLS, faults, expected_errors, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(expected in str(error), f'control failed for the wrong reason: {label}: {error}')
            continue
        raise ValueError(f'negative control accepted: {label}')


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
    (args.run / 'resolver-signed-stale-expiry-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"Signed expiry original processes: {', '.join(str(run[0][0][0]['process']) for run in runs)}")
    print(f"{len(result['trials'])} signed expiry trial agreed; {len(CONTROLS)} negative controls rejected")


if __name__ == '__main__':
    main()
