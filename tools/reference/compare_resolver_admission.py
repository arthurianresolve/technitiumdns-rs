#!/usr/bin/env python3
"""Verify original resolver queue saturation, cache bypass and recovery."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_sharing import packet, question


CONTROLS = (
    'removed a queued peer observation',
    'changed the overflow drop observation',
    'changed the warm cache answer at capacity',
    'hid an occupied resolver task',
    'hid a queued item',
    'reused process',
)


def work_name(inputs, index):
    return f"{inputs['worker_prefix']}{index}.{inputs['suffix']}"


def peer(record, name, inputs):
    require(record['source'] == '127.0.0.1' and record['name'] == name,
            'admission peer route or name differs')
    wire = bytes.fromhex(record['query_hex'])
    require(len(wire) >= 12, 'admission peer question is missing')
    dns_id = struct.unpack_from('!H', wire)[0]
    options = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, 0)
    payload = struct.pack('!6H', dns_id, 0x0100, 1, 0, 0, 1) + question({**inputs, 'name': name}) + options
    require(wire == payload, 'admission peer request flags or question differ')
    return {'name': name, 'source': record['source'], 'rd': True, 'cd': False, 'do': False}


def reply(record, name, address, ident, rcode, inputs):
    return packet(record, {**inputs, 'name': name, 'address': address}, ident, rcode)


def validate_trial(row, inputs):
    queue_size = inputs['queue_size']
    first_id = inputs['first_id']
    def expected_peer(name):
        return {'name': name, 'source': '127.0.0.1', 'rd': True, 'cd': False, 'do': False}
    def expected_reply(ident, address, rcode=0):
        return {'id': ident, 'rcode': rcode, 'answer': address if rcode == 0 else None,
                'ttl': inputs['ttl'] if rcode == 0 else None,
                'ede': [] if rcode == 0 else [{'code': 0, 'text': 'Waiting for resolver. Please try again.'}]}
    expected = {
        'case': 'S05-ADMISSION-001',
        'prime': expected_reply(first_id, inputs['warm_answer']),
        'warm_at_capacity': expected_reply(first_id + queue_size + 2, inputs['warm_answer']),
        'duplicate': expected_reply(first_id + queue_size + 3, None, 2),
        'retry': expected_reply(first_id + queue_size + 5, inputs['answer']),
        'tasks_at_capacity': queue_size + 1,
        'tasks_before_release': queue_size + 1,
        'tasks_after_drain': 0,
        'queue_at_capacity': queue_size,
        'queue_before_release': queue_size,
        'queue_after_drain': 0,
        'queue_filled_before_deadline': True,
        'overflow_window_complete': True,
        'overflow_had_no_reply': True,
        'prime_peer': expected_peer(inputs['warm_name']),
        'held_peer': expected_peer(work_name(inputs, 0)),
        'drained_peer': [expected_peer(work_name(inputs, index)) for index in range(1, queue_size + 1)],
        'retry_peer': expected_peer(work_name(inputs, queue_size + 1)),
        'quiet_peer_requests_at_capacity': 0,
        'quiet_peer_requests_after_retry': 0,
    }
    require(inputs['case'] == expected['case'] and queue_size == 50 and
            json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True),
            'admission queue, client replies, peer work or recovery differs')


def normalize(raw, inputs):
    require(len(raw) == 1, 'missing or unexpected admission observation')
    record, = raw
    queue_fill = record['queue_fill_ms']
    drop_observed = record['overflow_observed_ms']
    require(type(queue_fill) is int and 0 <= queue_fill < inputs['queue_wait_ms'],
            'admission queue did not fill before its deadline')
    require(type(drop_observed) is int and inputs['drop_observation_ms'] - 20 <= drop_observed
            < inputs['drop_observation_ms'] + 1000, 'admission overflow observation window differs')
    durations = [record[phase]['elapsed_ms'] for phase in ('prime', 'warm_at_capacity', 'duplicate', 'retry')]
    require(all(type(value) is int and value >= 0 for value in durations)
            and durations[0] < inputs['client_timeout_ms']
            and durations[1] < inputs['client_timeout_ms']
            and inputs['client_timeout_ms'] - 100 <= durations[2] < inputs['client_timeout_ms'] + 1000
            and durations[3] < inputs['client_timeout_ms'],
            'admission client deadline or cache-hit timing differs')
    row = {key: value for key, value in record.items() if key not in
           ('prime', 'warm_at_capacity', 'duplicate', 'retry', 'prime_peer', 'held_peer',
            'drained_peer', 'retry_peer', 'queue_fill_ms', 'overflow_observed_ms')}
    row['queue_filled_before_deadline'] = True
    row['overflow_window_complete'] = True
    queue_size = inputs['queue_size']
    first_id = inputs['first_id']
    for phase, name, address, ident, code in (
        ('prime', inputs['warm_name'], inputs['warm_answer'], first_id, 0),
        ('warm_at_capacity', inputs['warm_name'], inputs['warm_answer'], first_id + queue_size + 2, 0),
        ('duplicate', work_name(inputs, 0), None, first_id + queue_size + 3, 2),
        ('retry', work_name(inputs, queue_size + 1), inputs['answer'], first_id + queue_size + 5, 0),
    ):
        row[phase] = reply(record[phase], name, address, ident, code, inputs)
    row['prime_peer'] = peer(record['prime_peer'], inputs['warm_name'], inputs)
    row['held_peer'] = peer(record['held_peer'], work_name(inputs, 0), inputs)
    row['retry_peer'] = peer(record['retry_peer'], work_name(inputs, queue_size + 1), inputs)
    drained = record['drained_peer']
    require(len(drained) == queue_size and
            {event['name'] for event in drained} == {work_name(inputs, index) for index in range(1, queue_size + 1)},
            'admission queued peer membership differs')
    by_name = {event['name']: event for event in drained}
    row['drained_peer'] = [peer(by_name[work_name(inputs, index)], work_name(inputs, index), inputs)
                           for index in range(1, queue_size + 1)]
    validate_trial(row, inputs)
    return row


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int
            and left['process'] > 0 and right['process'] > 0 and left['process'] != right['process'],
            'capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    require(provenance == {key: value for key, value in right.items() if key != 'process'}
            and provenance['culture'] == 'en-US' and provenance['processors'] == 1
            and provenance['concurrency'] == 1 and provenance['queue_size'] == inputs['queue_size']
            and provenance['observation_ms'] == inputs['observation_ms'],
            'admission provenance or task pool configuration drift')
    first_row = normalize(first_rows, inputs)
    require(first_row == normalize(second_rows, inputs), 'admission independent observations differ')
    return {'provenance': provenance, 'trials': [first_row]}


def negative_controls(first, second, inputs):
    missing_peer = copy.deepcopy(second)
    missing_peer[1][0]['drained_peer'].pop()
    no_drop = copy.deepcopy(second)
    no_drop[1][0]['overflow_had_no_reply'] = False
    bad_warm = copy.deepcopy(second)
    reply_wire = bytearray.fromhex(bad_warm[1][0]['warm_at_capacity']['response_hex'])
    old = bytes((192, 0, 2, 3))
    require(reply_wire.count(old) == 1, 'control could not locate the warm address')
    bad_warm[1][0]['warm_at_capacity']['response_hex'] = reply_wire.replace(old, bytes((192, 0, 2, 2))).hex()
    hidden_task = copy.deepcopy(second)
    hidden_task[1][0]['tasks_at_capacity'] -= 1
    hidden_queue = copy.deepcopy(second)
    hidden_queue[1][0]['queue_at_capacity'] -= 1
    for label, fault, message in zip(CONTROLS,
            (missing_peer, no_drop, bad_warm, hidden_task, hidden_queue, first),
            ('queued peer membership differs', 'client replies, peer work or recovery differs',
             'surviving caller answer differs', 'client replies, peer work or recovery differs',
             'client replies, peer work or recovery differs',
             'independent processes'), strict=True):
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
    (args.run / 'resolver-admission-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"One capacity trial matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
