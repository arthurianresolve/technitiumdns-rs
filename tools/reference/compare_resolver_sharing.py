#!/usr/bin/env python3
"""Verify two original callers sharing a held recursive forwarding task."""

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
    'changed the timed-out caller reply',
    'changed the surviving caller answer',
    'removed the pending worker observation',
    'reused process',
)
ALL_EXPIRED_CONTROLS = (
    CONTROLS[0], 'changed the warm caller answer', CONTROLS[2],
    'removed the post-expiration worker observation', CONTROLS[3],
)
RECOVERY_CONTROLS = (
    *ALL_EXPIRED_CONTROLS[:-1], 'removed the worker cleanup observation',
    'changed the fresh caller answer', 'removed the fresh peer request',
    ALL_EXPIRED_CONTROLS[-1],
)


def question(inputs, name=None):
    name = name or inputs['name']
    labels = name.split('.')
    return b''.join(bytes([len(label)]) + label.encode('ascii') for label in labels) + b'\0\0\1\0\1'


def packet(exchange, inputs, ident, expected_rcode, name=None, address=None):
    name = name or inputs['name']
    address = address or inputs['address']
    suffix = question(inputs, name)
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, 0)
    sent = bytes.fromhex(exchange['query_hex'])
    actual_id = struct.unpack_from('!H', sent)[0]
    require(ident is None or actual_id == ident, 'shared-work request identifier differs')
    require(sent == struct.pack('!6H', actual_id, 0x0100, 1, 0, 0, 1) + suffix + opt,
            'shared-work request wire differs')

    received = bytes.fromhex(exchange['response_hex'])
    require(len(received) >= 12 and received[:2] == sent[:2]
            and received[12:12 + len(suffix)] == suffix, 'shared-work reply is uncorrelated')
    flags = struct.unpack_from('!H', received, 2)[0]
    require(flags == 0x8180 | expected_rcode, 'shared-work reply header differs')
    answers, authority, additional = sections(received, answer_owner=name.lower())
    require(not authority and len(additional) == 1 and additional[0][:2] == (41, 0),
            'shared-work reply sections differ')
    options = additional[0][2]
    require(received[-len(options) - 11:] == struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, len(options)) + options,
            'shared-work OPT header differs')
    _, ede = report_text((), additional)
    if expected_rcode == 2:
        require(not answers and ede == [{'code': 0, 'text': 'Waiting for resolver. Please try again.'}],
                'timed-out caller diagnostic differs')
        result = {'rcode': 2, 'answer': None, 'ttl': None, 'ede': ede}
    else:
        require(answers == [(1, inputs['ttl'], ipaddress.IPv4Address(address).packed)]
                and ede == [], 'fresh recovery answer differs' if name != inputs['name']
                else 'surviving caller answer differs')
        result = {'rcode': 0, 'answer': address, 'ttl': inputs['ttl'], 'ede': []}
    return {'id': actual_id, **result} if ident is not None else result


def validate_trial(row, inputs):
    all_expired = inputs['case'] == 'S05-SHARING-002'
    recovery = 'fresh_name' in inputs
    require(row['case'] == inputs['case'] and inputs['case'] in ('S05-SHARING-001', 'S05-SHARING-002'),
            'shared-work case differs')
    first_id = inputs['first_id']
    expected = {
        'case': inputs['case'],
        'first': {'id': first_id, 'rcode': 2, 'answer': None, 'ttl': None,
                  'ede': [{'code': 0, 'text': 'Waiting for resolver. Please try again.'}]},
        'second': ({'id': first_id + 1, 'rcode': 2, 'answer': None, 'ttl': None,
                    'ede': [{'code': 0, 'text': 'Waiting for resolver. Please try again.'}]}
                   if all_expired else {'id': first_id + 1, 'rcode': 0,
                                        'answer': inputs['address'], 'ttl': inputs['ttl'], 'ede': []}),
        'warm': {'id': first_id + 2, 'rcode': 0, 'answer': inputs['address'],
                 'ttl': inputs['ttl'], 'ede': []},
        'second_pending_at_first_reply': True,
        'worker_pending_at_first_reply': True,
        'peer': {'source': '127.0.0.1', 'rcode': 0, 'answer': inputs['address'],
                 'ttl': inputs['ttl'], 'ede': []},
        'peer_requests_before_release': 1,
        'peer_requests_after_release': 0,
    }
    if all_expired:
        expected['worker_pending_after_both_replies'] = True
    if recovery:
        fresh_answer = {'rcode': 0, 'answer': inputs['fresh_address'],
                        'ttl': inputs['ttl'], 'ede': []}
        expected.update(worker_released_after_reply=True,
                        fresh={'id': first_id + 3, **fresh_answer},
                        fresh_peer={'source': '127.0.0.1', **fresh_answer},
                        fresh_peer_requests=1, peer_requests_after_fresh=0)
    require(json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True),
            'shared-work result, peer count or worker state differs')


def normalize(raw, inputs):
    require(len(raw) == 1, 'missing or unexpected shared-work observation')
    record, = raw
    phases = ('first', 'second', 'warm') + (('fresh',) if 'fresh_name' in inputs else ())
    elapsed = [record[phase]['elapsed_ms'] for phase in phases]
    require(all(type(value) is int and value >= 0 for value in elapsed)
            and inputs['client_timeout_ms'] - 100 <= elapsed[0] < inputs['client_timeout_ms'] + 1000,
            'shared-work first caller deadline differs')
    if inputs['case'] == 'S05-SHARING-002':
        require(inputs['client_timeout_ms'] - 100 <= elapsed[1] < inputs['client_timeout_ms'] + 1000,
                'shared-work second caller deadline differs')
    else:
        require(elapsed[1] < inputs['client_timeout_ms']
                and inputs['join_delay_ms'] - 200 <= elapsed[0] - elapsed[1] <= inputs['join_delay_ms'] + 500,
                'shared-work surviving caller deadline or join offset differs')
    row = {key: value for key, value in record.items()
           if key not in ('first', 'second', 'warm', 'peer')}
    for offset, phase in enumerate(('first', 'second', 'warm')):
        row[phase] = packet(record[phase], inputs, inputs['first_id'] + offset,
                            2 if phase == 'first' or (phase == 'second' and inputs['case'] == 'S05-SHARING-002') else 0)
    row['peer'] = {'source': record['peer']['source'], **packet(record['peer'], inputs, None, 0)}
    if 'fresh_name' in inputs:
        require(elapsed[3] < inputs['client_timeout_ms'], 'fresh recovery caller deadline differs')
        row['fresh'] = packet(record['fresh'], inputs, inputs['first_id'] + 3, 0,
                              inputs['fresh_name'], inputs['fresh_address'])
        row['fresh_peer'] = {'source': record['fresh_peer']['source'],
                             **packet(record['fresh_peer'], inputs, None, 0,
                                      inputs['fresh_name'], inputs['fresh_address'])}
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
            and provenance['culture'] == 'en-US'
            and provenance.get('second_transport', 'udp') == inputs.get('second_transport', 'udp')
            and provenance['observation_ms'] == inputs['observation_ms'],
            'shared-work provenance drift')
    first_row = normalize(first_rows, inputs)
    require(first_row == normalize(second_rows, inputs), 'shared-work independent observations differ')
    return {'provenance': provenance, 'trials': [first_row]}


def negative_controls(first, second, inputs):
    bad_timeout = copy.deepcopy(second)
    reply = bad_timeout[1][0]['first']
    wire = bytearray.fromhex(reply['response_hex'])
    wire[3] = 0x80
    reply['response_hex'] = wire.hex()
    bad_answer = copy.deepcopy(second)
    reply = bad_answer[1][0]['warm' if inputs['case'] == 'S05-SHARING-002' else 'second']
    wire = bytearray.fromhex(reply['response_hex'])
    address = ipaddress.IPv4Address(inputs['address']).packed
    require(wire.count(address) == 1, 'control could not locate surviving A address')
    reply['response_hex'] = wire.replace(address, ipaddress.IPv4Address('192.0.2.3').packed).hex()
    no_worker = copy.deepcopy(second)
    no_worker[1][0]['worker_pending_at_first_reply'] = False
    faults = [bad_timeout, bad_answer, no_worker]
    messages = ['reply header differs', 'surviving caller answer differs',
                'worker state differs']
    controls = ALL_EXPIRED_CONTROLS if inputs['case'] == 'S05-SHARING-002' else CONTROLS
    if inputs['case'] == 'S05-SHARING-002':
        no_post_expiration_worker = copy.deepcopy(second)
        no_post_expiration_worker[1][0]['worker_pending_after_both_replies'] = False
        faults.append(no_post_expiration_worker)
        messages.append('worker state differs')
    if 'fresh_name' in inputs:
        no_cleanup = copy.deepcopy(second)
        no_cleanup[1][0]['worker_released_after_reply'] = False
        faults.append(no_cleanup)
        messages.append('worker state differs')
        bad_fresh = copy.deepcopy(second)
        fresh_wire = bytearray.fromhex(bad_fresh[1][0]['fresh']['response_hex'])
        fresh_address = ipaddress.IPv4Address(inputs['fresh_address']).packed
        require(fresh_wire.count(fresh_address) == 1, 'control could not locate fresh A address')
        bad_fresh[1][0]['fresh']['response_hex'] = fresh_wire.replace(
            fresh_address, ipaddress.IPv4Address('192.0.2.4').packed).hex()
        faults.append(bad_fresh)
        messages.append('fresh recovery answer differs')
        no_fresh_peer = copy.deepcopy(second)
        no_fresh_peer[1][0]['fresh_peer_requests'] = 0
        faults.append(no_fresh_peer)
        messages.append('worker state differs')
        controls = RECOVERY_CONTROLS
    faults.append(first)
    messages.append('independent processes')
    for label, fault, message in zip(controls, faults, messages, strict=True):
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
    controls = RECOVERY_CONTROLS if 'fresh_name' in inputs else (
        ALL_EXPIRED_CONTROLS if inputs['case'] == 'S05-SHARING-002' else CONTROLS)
    result['controls_rejected'] = list(controls)
    output = ('resolver-all-expired-recovery' if 'fresh_name' in inputs else
              'resolver-all-expired' if inputs['case'] == 'S05-SHARING-002' else
              'resolver-sharing-doh2' if inputs.get('second_transport') == 'doh2' else
              'resolver-sharing-dot' if inputs.get('second_transport') == 'dot' else 'resolver-sharing')
    (args.run / f'{output}-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"One shared-work trial matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f"{len(result['controls_rejected'])} negative controls rejected")


if __name__ == '__main__':
    main()
