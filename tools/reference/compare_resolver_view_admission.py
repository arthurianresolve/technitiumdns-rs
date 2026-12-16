#!/usr/bin/env python3
"""Verify original resolver admission when two policy views ask the same name."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import require
from compare_resolver_sharing import packet, question
from compare_resolver_views import expected_assemblies, peer_wire


CONTROLS = (
    'changed the selected route at capacity',
    'removed the canceled caller route',
    'changed the canceled TCP frame length',
    'hid an occupied task after cancellation',
    'changed the overflow client question',
    'changed the retry peer without changing its answer',
    'removed a queued peer observation',
    'changed the overflow drop observation',
    'left an occupied task after cleanup',
    'changed the retry answer',
    'reused process',
)


def load(run, capture):
    rows = [json.loads(line) for line in (run / f'{capture}-0' / 'reference.jsonl').read_text().splitlines()]
    require(len(rows) == 2, 'missing cross-view admission observation')
    return rows


def work_name(inputs, index):
    return f"{inputs['worker_prefix']}{index}.{inputs['suffix']}"


def selected_views(inputs):
    active = inputs['active_view']
    require((active, inputs['scenario']) in (
        (0, 'cross-view-at-capacity'), (1, 'reverse-cross-view-at-capacity')),
        'cross-view admission scenario or active view differs')
    return active, 1 - active


def route(inputs, view):
    client = inputs['clients'][view]
    return {
        'client': client, 'shadow': f'{client}/32', 'public_ecs': False,
        'routes': [{'protocol': 'Udp', 'endpoint': inputs['peers'][view], 'validation': False}],
    }


def peer(record, name, view, inputs):
    peer_wire(record['query_hex'], {**inputs, 'name': name})
    require({key: value for key, value in record.items() if key != 'query_hex'} == {
        'peer': inputs['peers'][view], 'source': '127.0.0.1', 'name': name,
    }, 'cross-view admission peer or question differs')
    return {'peer': inputs['peers'][view], 'source': '127.0.0.1', 'name': name,
            'rd': True, 'cd': False, 'do': False, 'public_ecs': False}


def validate_trial(row, inputs):
    queue_size = inputs['queue_size']
    held = work_name(inputs, 0)
    active, excluded = selected_views(inputs)
    counts = ('tasks_at_capacity', 'queue_at_capacity', 'tasks_before_release',
              'tasks_after_cancel', 'queue_after_cancel',
              'queue_before_release', 'tasks_after_drain', 'queue_after_drain',
              'quiet_peer0_after_cancel', 'quiet_peer1_after_cancel',
              'quiet_peer0_at_capacity', 'quiet_peer1_at_capacity',
              'quiet_peer0_after_retry', 'quiet_peer1_after_retry')
    require(all(type(row.get(field)) is int for field in counts)
            and all(type(value) is int for value in row.get('route_counts', [])),
            'cross-view admission count type differs')
    require(row.get('overflow_had_no_reply') is True
            and row.get('cancel_had_no_reply') is True
            and row.get('cancel_closed_before_deadline') is True
            and row.get('cancel_observed_after_deadline') is True
            and row.get('queue_filled_before_deadline') is True
            and row.get('overflow_window_complete') is True,
            'cross-view admission observation flags differ')
    active_peer = {'peer': inputs['peers'][active], 'source': '127.0.0.1',
                   'rd': True, 'cd': False, 'do': False, 'public_ecs': False}
    expected = {
        'case': 'S05-ADMISSION-001',
        'cancel_case': 'S05-ADMISSION-002',
        'scenario': inputs['scenario'],
        'active_view': active,
        'excluded_view': excluded,
        'held_peer': {'name': held, **active_peer},
        'drained_peer': [{'name': work_name(inputs, index), **active_peer}
                         for index in range(1, queue_size + 1)],
        'retry_peer': {'name': held, **(active_peer | {'peer': inputs['peers'][excluded]})},
        'retry': {'id': inputs['first_id'] + queue_size + 2, 'rcode': 0,
                  'answer': inputs['addresses'][excluded], 'ttl': inputs['ttl'], 'ede': []},
        'overflow_query': {'source': inputs['clients'][excluded], 'id': inputs['first_id'] + queue_size + 1,
                           'name': held, 'rd': True, 'cd': False, 'do': False},
        'cancel_query': {'transport': 'tcp', 'source': inputs['clients'][active],
                         'id': inputs['first_id'] + queue_size + 3,
                         'name': held, 'rd': True, 'cd': False, 'do': False},
        'route_counts': [queue_size + 2, 2],
        'cancel_route': route(inputs, active),
        'overflow_route': route(inputs, excluded),
        'retry_route': route(inputs, excluded),
        'tasks_at_capacity': queue_size + 1,
        'queue_at_capacity': queue_size,
        'tasks_after_cancel': queue_size + 1,
        'queue_after_cancel': queue_size,
        'tasks_before_release': queue_size + 1,
        'queue_before_release': queue_size,
        'tasks_after_drain': 0,
        'queue_after_drain': 0,
        'queue_filled_before_deadline': True,
        'overflow_window_complete': True,
        'overflow_had_no_reply': True,
        'cancel_had_no_reply': True,
        'cancel_closed_before_deadline': True,
        'cancel_observed_after_deadline': True,
        'quiet_peer0_after_cancel': 0,
        'quiet_peer1_after_cancel': 0,
        'quiet_peer0_at_capacity': 0,
        'quiet_peer1_at_capacity': 0,
        'quiet_peer0_after_retry': 0,
        'quiet_peer1_after_retry': 0,
    }
    require(inputs['case'] == expected['case'] and inputs['cancel_case'] == expected['cancel_case']
            and inputs['scenario'] == expected['scenario']
            and queue_size == 50 and row == expected,
            'cross-view admission capacity, route, peer, reply or cleanup differs')


def normalize(observed, inputs):
    queue_size = inputs['queue_size']
    active, excluded = selected_views(inputs)
    queue_fill = observed['queue_fill_ms']
    drop_observed = observed['overflow_observed_ms']
    retry_elapsed = observed['retry']['elapsed_ms']
    cancel_closed = observed['cancel_closed_after_ms']
    cancel_observed = observed['cancel_observed_after_ms']
    require(type(queue_fill) is int and 0 <= queue_fill < inputs['queue_wait_ms'],
            'cross-view admission queue fill deadline differs')
    require(type(drop_observed) is int
            and inputs['drop_observation_ms'] - 20 <= drop_observed < inputs['drop_observation_ms'] + 1000,
            'cross-view admission drop observation window differs')
    require(type(retry_elapsed) is int and 0 <= retry_elapsed < inputs['client_timeout_ms'],
            'cross-view admission retry deadline differs')
    require(type(cancel_closed) is int and 0 <= cancel_closed < inputs['client_timeout_ms']
            and type(cancel_observed) is int
            and inputs['cancel_wait_ms'] <= cancel_observed < inputs['cancel_wait_ms'] + 1000,
            'cross-view admission cancellation timing differs')
    routes = observed['routes']
    require(routes == [route(inputs, active)] * (queue_size + 2) + [route(inputs, excluded)] * 2,
            'cross-view admission selected route differs')
    cancel_name = work_name(inputs, 0)
    cancel_id = inputs['first_id'] + queue_size + 3
    cancel_wire = bytes.fromhex(observed['cancel_query_hex'])
    cancel_frame = bytes.fromhex(observed['cancel_frame_hex'])
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, 0)
    require(len(cancel_frame) >= 2 and struct.unpack_from('!H', cancel_frame)[0] == len(cancel_wire)
            and cancel_frame[2:] == cancel_wire, 'cross-view admission canceled TCP frame differs')
    require(observed['cancel_source'] == inputs['clients'][active]
            and cancel_wire == struct.pack('!6H', cancel_id, 0x0100, 1, 0, 0, 1)
            + question({'name': cancel_name}) + opt,
            'cross-view admission canceled client question differs')
    overflow_name = work_name(inputs, 0)
    overflow_id = inputs['first_id'] + queue_size + 1
    overflow_wire = bytes.fromhex(observed['overflow_query_hex'])
    require(observed['overflow_source'] == inputs['clients'][excluded]
            and overflow_wire == struct.pack('!6H', overflow_id, 0x0100, 1, 0, 0, 1)
            + question({'name': overflow_name}) + opt,
            'cross-view admission overflow client question differs')
    drained = observed['drained_peer']
    require(len(drained) == queue_size
            and {entry['name'] for entry in drained} ==
            {work_name(inputs, index) for index in range(1, queue_size + 1)},
            'cross-view admission queued peer membership differs')
    by_name = {entry['name']: entry for entry in drained}
    row = {key: value for key, value in observed.items() if key not in
           ('held_peer', 'drained_peer', 'retry_peer', 'retry', 'routes',
            'overflow_source', 'overflow_query_hex',
            'cancel_source', 'cancel_query_hex', 'cancel_frame_hex',
            'queue_fill_ms', 'overflow_observed_ms',
            'cancel_closed_after_ms', 'cancel_observed_after_ms')}
    row['queue_filled_before_deadline'] = True
    row['overflow_window_complete'] = True
    row['cancel_closed_before_deadline'] = True
    row['cancel_observed_after_deadline'] = True
    row['held_peer'] = peer(observed['held_peer'], work_name(inputs, 0), active, inputs)
    row['drained_peer'] = [peer(by_name[work_name(inputs, index)], work_name(inputs, index), active, inputs)
                           for index in range(1, queue_size + 1)]
    row['retry_peer'] = peer(observed['retry_peer'], work_name(inputs, 0), excluded, inputs)
    row['retry'] = packet(observed['retry'], {**inputs, 'name': work_name(inputs, 0),
                                               'address': inputs['addresses'][excluded]},
                          inputs['first_id'] + queue_size + 2, 0)
    row['route_counts'] = [queue_size + 2, 2]
    row['cancel_route'] = routes[queue_size + 1]
    row['overflow_route'] = routes[queue_size + 2]
    row['retry_route'] = routes[-1]
    row['cancel_query'] = {'transport': 'tcp', 'source': inputs['clients'][active],
                           'id': cancel_id, 'name': cancel_name,
                           'rd': True, 'cd': False, 'do': False}
    row['overflow_query'] = {'source': inputs['clients'][excluded], 'id': overflow_id,
                             'name': overflow_name, 'rd': True, 'cd': False, 'do': False}
    validate_trial(row, inputs)
    return row


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int
            and left['process'] > 0 and right['process'] > 0 and left['process'] != right['process'],
            'cross-view admission capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    require(provenance == {key: value for key, value in right.items() if key != 'process'}
            and provenance['culture'] == 'en-US' and provenance['runtime'].startswith('10.')
            and provenance['processors'] == 1 and provenance['concurrency'] == 1
            and provenance['queue_size'] == inputs['queue_size']
            and provenance['observation_ms'] == inputs['observation_ms'],
            'cross-view admission provenance or pool configuration differs')
    loaded = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in provenance['assemblies']}
    require(len(provenance['assemblies']) == 4 and loaded == expected_assemblies(),
            'cross-view admission loaded assembly digest differs')
    first_row = normalize(first_rows, inputs)
    require(first_row == normalize(second_rows, inputs),
            'cross-view admission independent observations differ')
    return {'provenance': provenance, 'trials': [first_row]}


def validate_report(report, inputs):
    provenance = report['provenance']
    loaded = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in provenance['assemblies']}
    require(len(provenance['assemblies']) == 4 and loaded == expected_assemblies()
            and provenance['culture'] == 'en-US' and provenance['runtime'].startswith('10.')
            and provenance['processors'] == 1 and provenance['concurrency'] == 1
            and provenance['queue_size'] == inputs['queue_size']
            and provenance['observation_ms'] == inputs['observation_ms']
            and report['controls_rejected'] == list(CONTROLS)
            and len(report['trials']) == 1,
            'submitted cross-view admission provenance or controls differ')
    validate_trial(report['trials'][0], inputs)


def negative_controls(first, second, inputs):
    active, excluded = selected_views(inputs)
    wrong_route = copy.deepcopy(second)
    wrong_route[1]['routes'][inputs['queue_size'] + 2] = route(inputs, active)
    missing_cancel_route = copy.deepcopy(second)
    missing_cancel_route[1]['routes'].pop(inputs['queue_size'] + 1)
    bad_cancel_frame = copy.deepcopy(second)
    frame_wire = bytearray.fromhex(bad_cancel_frame[1]['cancel_frame_hex'])
    frame_wire[1] -= 1
    bad_cancel_frame[1]['cancel_frame_hex'] = frame_wire.hex()
    hidden_cancel_task = copy.deepcopy(second)
    hidden_cancel_task[1]['tasks_after_cancel'] -= 1
    wrong_question = copy.deepcopy(second)
    overflow_wire = bytearray.fromhex(wrong_question[1]['overflow_query_hex'])
    overflow_wire[1] ^= 1
    wrong_question[1]['overflow_query_hex'] = overflow_wire.hex()
    wrong_peer = copy.deepcopy(second)
    wrong_peer[1]['retry_peer']['peer'] = inputs['peers'][active]
    missing_queue = copy.deepcopy(second)
    missing_queue[1]['drained_peer'].pop()
    false_drop = copy.deepcopy(second)
    false_drop[1]['overflow_had_no_reply'] = False
    orphan = copy.deepcopy(second)
    orphan[1]['tasks_after_drain'] = 1
    wrong_answer = copy.deepcopy(second)
    wire = bytearray.fromhex(wrong_answer[1]['retry']['response_hex'])
    original = ipaddress.IPv4Address(inputs['addresses'][excluded]).packed
    require(wire.count(original) == 1, 'cross-view answer control could not locate the address')
    wrong_answer[1]['retry']['response_hex'] = wire.replace(
        original, ipaddress.IPv4Address(inputs['addresses'][active]).packed).hex()
    for label, fault, message in zip(CONTROLS,
            (wrong_route, missing_cancel_route, bad_cancel_frame, hidden_cancel_task,
             wrong_question, wrong_peer, missing_queue, false_drop, orphan, wrong_answer, first),
            ('selected route differs', 'selected route differs', 'canceled TCP frame differs',
             'capacity, route, peer, reply or cleanup differs',
             'overflow client question differs',
             'peer or question differs', 'queued peer membership differs',
             'observation flags differ',
             'capacity, route, peer, reply or cleanup differs',
             'surviving caller answer differs', 'independent processes'), strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f'cross-view control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'cross-view negative control accepted: {label}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [load(args.run, capture) for capture in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    report = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    report['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    report['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-view-admission-comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f"One cross-view admission trial matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
