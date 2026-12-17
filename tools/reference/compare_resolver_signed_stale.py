#!/usr/bin/env python3
"""Verify live Technitium signed stale refresh ordering and replacement."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import require
from compare_resolver_validation import packet, peer_matches, read_trials, same_record
from policy_report_wire import after_name, sections


CONTROLS = (
    'kept the stale signed reply but lost the observed successful refresh on the next read',
    'cleared AD on the stale signed reply',
    'changed the stale RRSIG while retaining its covered type and algorithm',
    'hid the expiry reset after a rejected refresh',
    'reused process',
)


def signed_packet(row, query, offset, inputs):
    record_type = inputs.get('record_type', 1)
    reply = packet(row, query, offset, inputs, allowed_addresses=(inputs['address'], inputs['replacement_address']),
                   record_type=record_type)
    wire = bytes.fromhex(row['response_hex'])
    records, _, additional = sections(wire)
    require([kind for kind, _, _ in records] == [record_type, 46], 'signed stale reply is missing its address or RRSIG')
    opt = additional[0][2]
    require((len(opt) >= 4 and struct.unpack_from('!HH', opt) == (15, len(opt) - 4)) if reply['ede'] else not opt,
            'unexpected signed stale EDNS options')
    (_, ttl, _), (_, signature_ttl, body) = records
    covered, algorithm, labels, original_ttl = struct.unpack_from('!HBBI', body)
    signer = b''.join(bytes([len(label)]) + label.encode('ascii') for label in inputs['name'].split('.')) + b'\x00'
    require(labels == inputs['name'].count('.') + 1 and signature_ttl == ttl and body[18:-64] == signer,
            'signed stale RRSIG TTL, labels or signer differs')
    del reply['signatures']
    reply['ttl'] = ttl
    reply['signature'] = {'type_covered': covered, 'algorithm': algorithm, 'original_ttl': original_ttl}
    return reply, body[-64:]


def cache_state(inputs, address, ttl, original_ttl, *, stale=False, reset=False):
    return {'address': inputs[address], 'ttl': inputs[ttl], 'original_ttl': inputs[original_ttl],
            'proof': 'Secure', 'stale': stale, 'expiry_reset': reset, 'ad': True}


def validate_trials(trials, inputs):
    record_type = inputs.get('record_type', 1)
    require([(row['case'], row['scenario']) for row in trials] ==
            [(spec['case'], spec['scenario']) for spec in inputs['trials']], 'missing or unexpected signed stale trial')
    for row, spec in zip(trials, inputs['trials'], strict=True):
        after_stale = spec['release'] == 'after_stale'
        require(row['validation'] is True and row['reply_before_release'] is after_stale
                and row['wait_outcome'] == ('elapsed' if after_stale else 'early'), 'unexpected signed stale wait or release order')
        peer = row['peer']
        require(len(peer) == 9, 'missing or unexpected signed stale peer request')
        peer_matches(peer[:-1], {'scenario': 'signed', 'validation': True}, inputs, question_type=record_type)
        require(peer[0].get('leaf') == 'prime' and all('leaf' not in request for request in peer[1:-1])
                and peer[-1] == (peer[0] | {'leaf': 'refresh'}), 'missing signed stale prime or refresh peer observation')
        secure = spec['refresh'] == 'secure'
        published = (cache_state(inputs, 'replacement_address', 'replacement_ttl', 'replacement_ttl') if secure else
                     cache_state(inputs, 'address', 'expiry_reset_ttl', 'prime_ttl', reset=True))
        require(row['primed'] == cache_state(inputs, 'address', 'prime_ttl', 'prime_ttl')
                and row['expired'] == cache_state(inputs, 'address', 'stale_answer_ttl', 'prime_ttl', stale=True)
                and row['published'] == published
                and all(type(state[key]) is bool for state in (row['primed'], row['expired'], row['published'])
                        for key in ('ad', 'stale', 'expiry_reset')),
                'signed stale cache proof, expiry reset or publication differs')
        require(len(row['replies']) == len(inputs['queries']), 'missing signed stale reply phase')
        for offset, (reply, query) in enumerate(zip(row['replies'], inputs['queries'], strict=True)):
            phase = query['phase']
            require(reply['id'] == inputs['first_id'] + offset and reply['phase'] == phase
                    and reply['ad'] is True and reply['cd'] is query['cd'] and reply['rcode'] == 0
                    and reply['answers'] == [record_type, 46], 'signed stale reply header or answer types differ')
            replaced = secure and phase in ('next', 'next_cd')
            valid_ttl = inputs['replacement_ttl'] if replaced else inputs['prime_ttl']
            ttl = valid_ttl if phase == 'prime' or replaced else inputs[
                'stale_answer_ttl' if phase == 'first' and after_stale else 'expiry_reset_ttl']
            require(reply['addresses'] == [inputs['replacement_address' if replaced else 'address']]
                    and reply['ttl'] == ttl, 'signed stale reply address or expiry differs')
            require(reply['signature'] == {'type_covered': record_type, 'algorithm': 15, 'original_ttl': valid_ttl,
                                           'generation': 'replacement' if replaced else 'prime'},
                    'signed stale signature generation differs')
            ede = [] if phase == 'prime' or replaced else [{'code': 3, 'text': inputs['name'] + ' RRSIG IN'}]
            require(reply['ede'] == ede, 'signed stale extended error differs')
            require(type(reply['peer_queries']) is int and reply['peer_queries'] == (8 if phase == 'prime' else 9),
                    'signed stale reply lacks the bounded peer observation')


def validate_candidate(candidate, reference, inputs):
    trials = candidate['trials']
    require([(row['case'], row['scenario']) for row in trials] ==
            [(row['case'], row['scenario']) for row in reference], 'missing or unexpected candidate signed stale trial')
    for row, expected in zip(trials, reference, strict=True):
        validate_candidate_trial(row, expected, inputs)
    valid = next(row for row in reference if row['scenario'] == 'stale_valid')
    expiry = candidate['expiry_control']
    require(expiry['case'] == valid['case'] and expiry['scenario'] == 'stale_signature_expiry', 'missing signature-expiry control')
    validate_candidate_trial(expiry, valid, inputs, expired=True)


# Matches SHORT_SIGNATURE_LIFETIME in validation_trials/reference_peer.rs.
# cache_age_at_refresh records the offset applied by cache_trials/signed.rs.
SIGNATURE_EXPIRY_SECONDS = 10


def candidate_peer_trace(inputs, scenario):
    """The pinned Hickory profile walks the delegation in a different order from the original."""
    name = inputs['name'] + '.'

    def query(owner, kind, **extra):
        return dict(source='127.0.0.1', name=owner, type=kind, rd=True, do=True, cd=False, **extra)

    prime = [query(name, 1, leaf='prime')]
    for owner in (name, 'example.com.', 'com.'):
        prime.extend((query(owner, 48), query(owner, 43)))
    prime.append(query('.', 48))
    attempts = {'stale_bogus_early': 1, 'stale_bogus_late': 3,
                'stale_valid': 3, 'stale_signature_expiry': 3}[scenario]
    refresh = [query(name, 1, leaf='refresh')] * attempts + [query(name, 48)]
    return prime, refresh


def validate_candidate_trial(row, expected, inputs, *, expired=False):
    replies = [{key: value for key, value in reply.items() if key != 'peer_queries'} for reply in expected['replies']]
    if expired:
        # This control deliberately evicts the stale entry. The first client waits for the replacement.
        replies[1] = replies[2] | {'id': replies[1]['id'], 'phase': replies[1]['phase']}
    require(same_record(row['replies'], replies),
            'candidate signed replies differ from the approved wire observations')
    require(row['retained_after_first'] is (expected['reply_before_release'] and not expired)
            and row['expired_signature_evicted'] is expired, 'candidate signed worker retention or eviction differs')
    age = row['cache_age_at_refresh']
    require(type(age) is int and age == (SIGNATURE_EXPIRY_SECONDS if expired else inputs['prime_ttl'])
            and inputs['prime_ttl'] <= age < inputs['prime_ttl'] + inputs['stale_window'], 'candidate signed cache age differs')
    refreshed = expected['published']['address'] == inputs['replacement_address']
    expiry = age + inputs['replacement_ttl'] if refreshed else inputs['prime_ttl']
    publication = {
        'address': expected['published']['address'],
        'authentication': {key: value for key, value in replies[2]['signature'].items() if key != 'generation'},
        'generation': 2 if refreshed else 1, 'expires_at': expiry,
        'stale_until': expiry + inputs['stale_window'],
        'retry_at': 0 if refreshed else age + inputs['expiry_reset_ttl'],
    }
    require(same_record(row['published'], publication), 'candidate signed cache publication or expiry differs')
    prime, refresh = candidate_peer_trace(inputs, row['scenario'])
    counts = [row.get(key + '_peer_queries') for key in ('prime', 'refresh', 'warm')]
    require(same_record(counts, [len(prime), len(refresh), 0])
            and same_record(row.get('peer'), prime + refresh),
            'candidate signed reply lacks its observed peer activity')


def normalize(header, raw, peer, inputs):
    spec = next((trial for trial in inputs['trials'] if trial['scenario'] == header['scenario']), None)
    require(spec is not None, 'unexpected signed stale reference scenario')
    require(len(raw) == 1 and len(raw[0]['replies']) == len(inputs['queries']), 'missing signed stale reply observations')
    row, = raw
    replies = []
    signatures = []
    for offset, (reply, query) in enumerate(zip(row['replies'], inputs['queries'], strict=True)):
        observed, signature = signed_packet(reply, query, offset, inputs)
        replies.append(observed)
        signatures.append(signature)
    prime, _, next_reply, next_cd = signatures
    require(next_reply == next_cd, 'signed stale subsequent reads used different RRSIGs')
    for reply, signature in zip(replies, signatures, strict=True):
        reply['signature']['generation'] = 'prime' if signature == prime else 'replacement'
    elapsed = row['elapsed_ms']
    require(type(elapsed) is int and 0 <= elapsed < inputs['client_timeout_ms'], 'invalid signed stale elapsed time')
    return {'case': spec['case'], 'scenario': header['scenario'], 'validation': header['validation'],
            'primed': row['primed'], 'expired': row['expired'], 'published': row['published'],
            'wait_outcome': 'elapsed' if elapsed >= inputs['refresh_wait_ms'] - 5 else 'early',
            'reply_before_release': row['reply_before_release'], 'replies': replies, 'peer': peer}


def compare(first, second, inputs):
    runs = []
    processes = set()
    provenance = None
    for captures in (first, second):
        trials = []
        for (header, rows), peer in captures:
            process = header['process']
            require(type(process) is int and process > 0 and process not in processes, 'capture did not use independent processes')
            processes.add(process)
            observed = {key: header[key] for key in ('culture', 'observation_ms', 'assemblies')}
            if provenance is None:
                provenance = observed
            require(observed == provenance and observed['culture'] == 'en-US'
                    and observed['observation_ms'] == inputs['observation_ms'], 'signed stale provenance drift')
            trials.append(normalize(header, rows, peer, inputs))
        validate_trials(trials, inputs)
        runs.append(trials)
    require(runs[0] == runs[1], 'original signed stale observations differ')
    return {'provenance': provenance, 'trials': runs[0]}


def negative_controls(first, second, inputs):
    lost_refresh = copy.deepcopy(second)
    next_read = lost_refresh[0][0][1][0]['replies'][2]
    wire = bytes.fromhex(next_read['response_hex'])
    records, _, _ = sections(wire)
    record_type = inputs.get('record_type', 1)
    address_size = 4 if record_type == 1 else 16
    first_rr = after_name(wire, 12) + 4
    first_rdata = after_name(wire, first_rr) + 10
    old = ipaddress.ip_address(inputs['address']).packed
    require(records[0][0] == record_type and wire[first_rdata:first_rdata + address_size] == records[0][2],
            'control could not locate refreshed address')
    next_read['response_hex'] = (wire[:first_rdata] + old + wire[first_rdata + address_size:]).hex()

    bad_ad = copy.deepcopy(second)
    reply = bad_ad[0][0][1][0]['replies'][1]
    wire = bytearray.fromhex(reply['response_hex'])
    wire[3] ^= 0x20
    reply['response_hex'] = wire.hex()
    reply['ad'] = False

    bad_signature = copy.deepcopy(second)
    reply = bad_signature[0][0][1][0]['replies'][1]
    wire = bytearray.fromhex(reply['response_hex'])
    _, _, additional = sections(wire)
    last_signature_byte = len(wire) - len(additional[0][2]) - 12
    wire[last_signature_byte] ^= 1
    reply['response_hex'] = wire.hex()

    bad_reset = copy.deepcopy(second)
    bad_reset[1][0][1][0]['published']['expiry_reset'] = False
    for label, fault, message in zip(CONTROLS, (lost_refresh, bad_ad, bad_signature, bad_reset, first),
            ('reply address or expiry differs', 'reply header or answer types differ', 'signature generation differs',
             'cache proof, expiry reset or publication differs', 'independent processes'), strict=True):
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
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    runs = read_trials(args.run, inputs)
    result = compare(*runs, inputs)
    negative_controls(*runs, inputs)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-signed-stale-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    for capture, trials in zip(('a', 'b'), runs, strict=True):
        print(f"Capture {capture} server processes: {', '.join(str(header['process']) for (header, _), _ in trials)}")
    print(f"{len(result['trials'])} signed stale trials agreed; {len(CONTROLS)} negative controls rejected")


if __name__ == '__main__':
    main()
