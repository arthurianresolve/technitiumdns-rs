#!/usr/bin/env python3
"""Verify live Technitium stale refresh ordering and cache replacement."""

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
    'kept the stale reply but lost the observed successful refresh on the next read',
    'removed the upstream refresh observation',
    'released the peer before the recorded stale reply',
    'reused process',
)
RCODE = {'positive': 0, 'nodata': 0, 'nxdomain': 3, 'servfail': 2}


def packets(exchange, ident, inputs):
    question = b''.join(bytes([len(label)]) + label.encode('ascii') for label in inputs['name'].split('.'))
    question += b'\x00' + struct.pack('!HH', 1, 1)
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, 0)
    query = bytes.fromhex(exchange['query_hex'])
    query_id = struct.unpack_from('!H', query)[0]
    require(ident is None or query_id == ident, 'unexpected stale trial client identifier')
    require(query == struct.pack('!6H', query_id, 0x0100, 1, 0, 0, 1) + question + opt,
            'stale trial query differs')

    wire = bytes.fromhex(exchange['response_hex'])
    answers, authority, additional = sections(wire)
    wire_id, flags, questions = struct.unpack_from('!HHH', wire)
    require(wire_id == query_id and questions == 1 and wire[12:12 + len(question)] == question,
            'uncorrelated stale trial DNS reply')
    require(flags & 0xFFF0 == 0x8180, 'unexpected stale trial header flags')
    require(len(additional) == 1 and additional[0][:2] == (41, 0), 'unexpected stale trial OPT')
    opt_data = additional[0][2]
    require(wire[-len(opt_data) - 11:] == struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, len(opt_data)) + opt_data,
            'stale trial OPT header differs')
    records = []
    for kind, ttl, body in answers:
        require(kind == 1 and len(body) == 4, 'unexpected stale trial answer')
        records.append({'type': kind, 'ttl': ttl, 'address': str(ipaddress.IPv4Address(body)), 'serial': None})
    for kind, ttl, body in authority:
        require(kind == 6 and len(body) >= 22, 'unexpected stale trial authority')
        serial, refresh, retry, expire, minimum = struct.unpack('!5I', body[-20:])
        require((refresh, retry, expire) == (60, 60, 600) and minimum in (inputs['prime_ttl'], inputs['refresh_ttl']),
                'unexpected stale trial SOA fields')
        records.append({'type': kind, 'ttl': ttl, 'address': None, 'serial': serial})
    _, ede = report_text((), additional)
    # These synthetic requests have EDNS and never carry AD, CD or DO.
    result = {'rcode': flags & 0xF, 'records': records, 'ede': ede}
    return {'id': ident, **result} if ident is not None else result


def state(kind, ttl, address, serial):
    records = []
    if kind == 'positive':
        records.append({'type': 1, 'ttl': ttl, 'address': address, 'serial': None})
    elif kind in ('nxdomain', 'nodata'):
        records.append({'type': 6, 'ttl': ttl, 'address': None, 'serial': serial})
    return {'rcode': RCODE[kind], 'records': records, 'ede': []}


def cache_state(reply, original_ttl, stale=False, reset=False):
    return {**reply, 'ede': [entry['code'] for entry in reply['ede']], 'records': [
        {**record, 'original_ttl': original_ttl, 'stale': stale, 'expiry_reset': reset, 'proof': 'Disabled'}
        for record in reply['records']
    ]}


def stale_state(kind, ttl, inputs):
    result = state(kind, ttl, inputs['old_address'], 1)
    result['ede'] = [{'code': 19 if kind == 'nxdomain' else 3, 'text': inputs['name'] + ' A IN'}]
    return result


def validate_trials(rows, inputs):
    expected_cases = [(spec['case'], spec['name']) for spec in inputs['scenarios']]
    require([(row['case'], row['scenario']) for row in rows] == expected_cases, 'missing or unexpected stale trial')
    next_id = inputs['first_id']
    for row, spec in zip(rows, inputs['scenarios'], strict=True):
        prime_kind, refresh_kind = spec['prime'], spec['refresh']
        prime_ttl, refresh_ttl = inputs['prime_ttl'], inputs['refresh_ttl']
        refresh = state(refresh_kind, refresh_ttl, inputs['new_address'], 2)
        expected_peer = [refresh]
        if prime_kind == 'none':
            require(row['prime'] is row['primed'] is row['expired'] is row['before'] is None,
                    'empty cache trial unexpectedly contains a primed entry')
        else:
            prime = state(prime_kind, prime_ttl, inputs['old_address'], 1)
            require(row['prime'] == {'id': next_id, **prime} and row['primed'] == cache_state(prime, prime_ttl),
                    'cache prime did not retain the controlled reply')
            next_id += 1
            expired = cache_state(stale_state(prime_kind, inputs['stale_answer_ttl'], inputs), prime_ttl, stale=True)
            require(row['expired'] == expired and row['before'] == (None if spec.get('short_window') else expired),
                    'stale eligibility differs before the refresh')
            expected_peer.insert(0, prime)
        require(row['peer'] == [{'source': '127.0.0.1', **response} for response in expected_peer],
                'missing or unexpected peer refresh observation')
        require(row['reply_before_release'] is (spec['release'] == 'after_stale'), 'stale reply and peer release order differs')
        require(row['wait_outcome'] == ('early' if spec['release'] == 'on_request' else 'elapsed'),
                'unexpected client wait outcome')
        expected = refresh
        published = cache_state(refresh, refresh_ttl)
        if refresh_kind == 'servfail':
            expected = stale_state(prime_kind, inputs['expiry_reset_ttl'], inputs)
            published = cache_state(expected, prime_ttl, reset=True)
        first = stale_state(prime_kind, inputs['stale_answer_ttl'], inputs) if spec['release'] == 'after_stale' else expected
        require(row['first'] == {'id': next_id, **first}, 'first client response differs at the refresh boundary')
        require(row['published'] == published, 'refresh did not establish the expected effective cache expiry')
        require(row['next'] == {'id': next_id + 1, **expected}, 'next read did not return the published cache data')
        require(type(row['next_peer_queries']) is int and row['next_peer_queries'] == 0,
                'warm peer activity is missing or nonzero')
        next_id += 2


def validate_candidate(trials, reference, inputs):
    originals = {row['scenario']: row for row in reference}
    require([(row['backend'], row['scenario']) for row in trials] ==
            [(backend, scenario) for backend in ('hickory', 'mock') for scenario in originals],
            'missing or unexpected candidate stale trial')
    for row in trials:
        expected = originals[row['scenario']]
        for phase in ('first', 'next'):
            reply = expected[phase]
            [record] = reply['records']
            ede = reply['ede']
            require(len(ede) <= 1, 'unexpected EDE count in the original stale reply')
            observed = {'ttl': record['ttl'], 'ede': ede[0]['code'] if ede else None, 'authenticated_data': False}
            if ede:
                observed['ede_text'] = ede[0]['text']
            if record['type'] == 1:
                observed['address'] = record['address']
            else:
                require(record['type'] == 6 and record['serial'] in (1, 2), 'unexpected original negative authority')
                observed['negative'] = {'rcode': reply['rcode'], 'owner': inputs['negative_zone'] + '.',
                                        'serial': record['serial'],
                                        'minimum': inputs['prime_ttl'] if record['serial'] == 1 else inputs['refresh_ttl']}
            wire = row['observed_' + phase]
            require(wire['authenticated_data'] is False and type(wire['ttl']) is int and wire == observed,
                    'submitted candidate stale reply differs from the original capture')
        require(type(row['next_peer_queries']) is int and row['next_peer_queries'] == expected['next_peer_queries']
                and row['worker_retained_after_stale'] is expected['reply_before_release'],
                'candidate stale background work or warm peer count differs')


def normalize(raw, inputs):
    rows = []
    next_id = inputs['first_id']
    for raw_row in raw:
        row = dict(raw_row)
        for phase in ('prime', 'first', 'next'):
            if raw_row[phase] is not None:
                row[phase] = packets(raw_row[phase], next_id, inputs)
                next_id += 1
        row['peer'] = [{'source': exchange['source'], **packets(exchange, None, inputs)} for exchange in raw_row['peer']]
        elapsed = raw_row['first']['elapsed_ms']
        require(type(elapsed) is int and 0 <= elapsed < inputs['client_timeout_ms'], 'invalid stale trial elapsed time')
        row['wait_outcome'] = 'elapsed' if elapsed >= inputs['refresh_wait_ms'] - 5 else 'early'
        rows.append(row)
    validate_trials(rows, inputs)
    return rows


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int and left['process'] != right['process'],
            'capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    require(provenance == {key: value for key, value in right.items() if key != 'process'}
            and provenance['culture'] == 'en-US' and provenance['quiet_window_ms'] == inputs['quiet_window_ms'],
            'stale trial provenance drift')
    rows = normalize(first_rows, inputs)
    require(rows == normalize(second_rows, inputs), 'stale trial observations differ')
    return {'provenance': provenance, 'trials': rows}


def negative_controls(first, second, inputs):
    lost_refresh = copy.deepcopy(second)
    reply = lost_refresh[1][0]['next']
    wire = bytes.fromhex(reply['response_hex'])
    old = ipaddress.IPv4Address(inputs['old_address']).packed
    new = ipaddress.IPv4Address(inputs['new_address']).packed
    require(wire.count(new) == 1, 'control could not locate the observed refresh A record')
    reply['response_hex'] = wire.replace(new, old).hex()
    no_peer = copy.deepcopy(second)
    no_peer[1][0]['peer'].pop()
    bad_order = copy.deepcopy(second)
    bad_order[1][0]['reply_before_release'] = False
    for label, fault, message in zip(CONTROLS, (lost_refresh, no_peer, bad_order, first),
            ('next read did not return', 'peer refresh observation', 'peer release order', 'independent processes'), strict=True):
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
    (args.run / 'resolver-stale-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"{len(result['trials'])} stale refresh trials matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
