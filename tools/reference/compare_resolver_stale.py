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
    answers, authority, additional = sections(wire, answer_owner=inputs['name'], authority_owner=inputs['negative_zone'])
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


def answer_data(record, rcode, inputs):
    if record['type'] == 1:
        return {'address': record['address']}
    require(record['type'] == 6 and record['serial'] in (1, 2), 'unexpected original negative authority')
    return {'negative': {'rcode': rcode, 'owner': inputs['negative_zone'] + '.', 'serial': record['serial'],
                         'minimum': inputs['prime_ttl'] if record['serial'] == 1 else inputs['refresh_ttl']}}


def check_record(actual, expected, label):
    # JSON equality keeps Boolean, integer and floating point evidence distinct.
    require(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True), f'{label} differs')


def validate_candidate_trial(row, expected, spec, inputs):
    label = f"{row['backend']}/{row['scenario']}"
    primed = expected['prime'] is not None
    failed = spec['refresh'] == 'servfail'
    late = expected['reply_before_release']
    window = inputs['short_stale_window'] if spec.get('short_window') else inputs['stale_window']
    # The probe starts at zero and advances to expiry, or to the end of stale eligibility.
    now = inputs['prime_ttl'] if primed else 0
    if spec.get('short_window'):
        now += window
    generation = 2 if primed and not failed else 1
    published = expected['published']
    [record] = published['records']
    expires = (0 if failed else now) + record['original_ttl']
    entry = dict(answer_data(record, published['rcode'], inputs), generation=generation,
                 expires_at=expires, stale_until=expires + window,
                 retry_at=now + inputs['expiry_reset_ttl'] if failed else 0)
    check_record(row.get('published'), entry, f'{label}: published cache state')

    for phase in ('first', 'next'):
        reply = expected[phase]
        [record] = reply['records']
        data = answer_data(record, reply['rcode'], inputs)
        ede = reply['ede']
        require(len(ede) <= 1, 'unexpected EDE count in the original stale reply')
        wire = dict(data, ttl=record['ttl'], ede=ede[0]['code'] if ede else None, authenticated_data=False)
        if ede:
            wire['ede_text'] = ede[0]['text']
        check_record(row.get('observed_' + phase), wire, f'{label}: {phase} wire reply')

        if failed:
            source, refresh = 'stale_cache', 'failure_backoff'
        elif phase == 'first' and late:
            source, refresh = 'stale_cache', 'started'
        else:
            source, refresh = ('upstream' if phase == 'first' else 'fresh_cache'), None
        result = dict(data, ttl=record['ttl'], source=source, refresh=refresh,
                      generation=1 if phase == 'first' and late else generation)
        check_record(row.get(phase), result, f'{label}: {phase} worker result')

    # Retry counts belong to this pinned probe profile. The original and mock use one attempt.
    attempts = 1
    if row['backend'] == 'hickory':
        if failed or spec['release'] == 'after_wait':
            attempts = 3
        elif late:
            attempts = 2
    peer = {'source': '127.0.0.21', 'peer': '127.0.0.11', 'question': inputs['name'] + '.', 'record_type': 'A'}
    require(row.get('peer_queries') == [peer] * (int(primed) + attempts), f'{label}: peer trace differs')
    require(type(row.get('next_peer_queries')) is int and row['next_peer_queries'] == expected['next_peer_queries']
            and row.get('worker_retained_after_stale') is late,
            f'{label}: candidate stale background work or warm peer count differs')


def validate_candidate(trials, reference, inputs):
    originals = {row['scenario']: row for row in reference}
    specs = {spec['name']: spec for spec in inputs['scenarios']}
    require(len(originals) == len(reference) and list(originals) == list(specs),
            'original stale trial membership differs')
    require([(r['backend'], r['scenario']) for r in trials] ==
            [(backend, name) for backend in ('hickory', 'mock') for name in specs],
            'missing or unexpected candidate stale trial')
    for row in trials:
        name = row['scenario']
        validate_candidate_trial(row, originals[name], specs[name], inputs)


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
