#!/usr/bin/env python3
"""Compare two staggered original callers with eligible or expired stale data."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path

from compare_policy_lists import read_capture, require
from compare_resolver_stale import packets, stale_state, state


CONTROLS = (
    'changed the first stale answer',
    'changed the second stale answer',
    'removed the pending shared worker',
    'changed the refreshed peer answer',
    'changed the warm answer',
    'reused process',
)
INELIGIBLE_CONTROLS = (
    'changed the first fresh answer', 'changed the second fresh answer',
    'removed the pending shared worker', 'changed the refreshed peer answer',
    'changed the warm answer', 'reused process',
)


def validate_trial(row, inputs):
    ineligible = inputs.get('ineligible', False)
    first_id = inputs['first_id']
    old = state('positive', inputs['prime_ttl'], inputs['old_address'], 1)
    new = state('positive', inputs['refresh_ttl'], inputs['new_address'], 2)
    first_reply = new if ineligible else stale_state('positive', inputs['stale_answer_ttl'], inputs)
    expected = {
        'case': 'S05-SHARING-001',
        'prime': {'id': first_id, **old},
        'first': {'id': first_id + 1, **first_reply},
        'second': {'id': first_id + 2, **first_reply},
        'warm': {'id': first_id + 3, **new},
        'stale_eligible_before_refresh': not ineligible,
        'worker_released_after_reply': True,
        'peer_prime': {'source': '127.0.0.1', **old},
        'peer_refresh': {'source': '127.0.0.1', **new},
        'peer_requests_before_release': 1,
        'peer_requests_after_release': 0,
    }
    if ineligible:
        expected.update(first_pending_after_wait=True, second_pending_after_wait=True,
                        worker_pending_before_release=True)
    else:
        expected.update(second_pending_at_first_stale=True,
                        worker_pending_at_first_stale=True,
                        worker_pending_after_both_stale=True)
    require(inputs['case'] == expected['case'] and
            json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True),
            'stale-sharing result, peer count or worker state differs')


def normalize(raw, inputs):
    require(len(raw) == 1, 'missing or unexpected stale-sharing observation')
    record, = raw
    wait = inputs['refresh_wait_ms']
    elapsed = [record[phase]['elapsed_ms'] for phase in ('prime', 'first', 'second', 'warm')]
    require(all(type(value) is int and value >= 0 for value in elapsed)
            and elapsed[0] < inputs['client_timeout_ms']
            and elapsed[3] < inputs['client_timeout_ms'],
            'stale-sharing prime or warm deadline differs')
    if inputs.get('ineligible'):
        release = inputs['release_delay_ms']
        join = inputs['join_delay_ms']
        require(wait <= elapsed[1] < inputs['client_timeout_ms']
                and release - join - 100 <= elapsed[2] < inputs['client_timeout_ms'],
                'stale-sharing ineligible callers completed before peer release')
    else:
        require(wait - 100 <= elapsed[1] < wait + 500
                and wait - 100 <= elapsed[2] < wait + 500,
                'stale-sharing caller wait differs')
    row = {key: value for key, value in record.items()
           if key not in ('prime', 'first', 'second', 'warm', 'peer_prime', 'peer_refresh')}
    for offset, phase in enumerate(('prime', 'first', 'second', 'warm')):
        row[phase] = packets(record[phase], inputs['first_id'] + offset, inputs)
    for phase in ('peer_prime', 'peer_refresh'):
        row[phase] = {'source': record[phase]['source'],
                      **packets(record[phase], None, inputs)}
    validate_trial(row, inputs)
    return row


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int
            and left['process'] > 0 and right['process'] > 0 and left['process'] != right['process'],
            'stale-sharing capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    require(provenance == {key: value for key, value in right.items() if key != 'process'}
            and provenance['culture'] == 'en-US'
            and provenance['observation_ms'] == inputs['observation_ms'],
            'stale-sharing provenance drift')
    trial = normalize(first_rows, inputs)
    require(trial == normalize(second_rows, inputs), 'stale-sharing independent observations differ')
    return {'provenance': provenance, 'trials': [trial]}


def negative_controls(first, second, inputs):
    faults = []
    first_address = inputs['new_address'] if inputs.get('ineligible') else inputs['old_address']
    for phase, address, replacement in (
        ('first', first_address, '192.0.2.3'),
        ('second', first_address, '192.0.2.3'),
        ('peer_refresh', inputs['new_address'], '192.0.2.3'),
        ('warm', inputs['new_address'], '192.0.2.3'),
    ):
        altered = copy.deepcopy(second)
        wire = bytearray.fromhex(altered[1][0][phase]['response_hex'])
        address_bytes = ipaddress.IPv4Address(address).packed
        require(wire.count(address_bytes) == 1, f'control could not locate {phase} A address')
        altered[1][0][phase]['response_hex'] = wire.replace(
            address_bytes, ipaddress.IPv4Address(replacement).packed).hex()
        faults.append(altered)
    no_worker = copy.deepcopy(second)
    no_worker[1][0]['worker_pending_before_release' if inputs.get('ineligible')
                    else 'worker_pending_after_both_stale'] = False
    controls = (faults[0], faults[1], no_worker, faults[2], faults[3], first)
    labels = INELIGIBLE_CONTROLS if inputs.get('ineligible') else CONTROLS
    for label, fault, message in zip(labels, controls,
            ('stale-sharing result', 'stale-sharing result', 'worker state differs',
             'stale-sharing result', 'stale-sharing result', 'independent processes'), strict=True):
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
    labels = INELIGIBLE_CONTROLS if inputs.get('ineligible') else CONTROLS
    result['controls_rejected'] = list(labels)
    output = 'resolver-stale-sharing-ineligible' if inputs.get('ineligible') else 'resolver-stale-sharing'
    (args.run / f'{output}-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"One stale-sharing trial matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(labels)} negative controls rejected')


if __name__ == '__main__':
    main()
