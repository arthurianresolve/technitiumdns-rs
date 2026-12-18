#!/usr/bin/env python3
"""Compare independent pinned-server signed-negative DNS observations."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct

from compare_policy_lists import require
from compare_resolver_validation import read_trials, same_record
from compare_resolver_validation_dual_signature import expected_assemblies
from policy_report_wire import record_sections, report_text


CONTROLS = (
    'wire AD changed',
    'authority observation removed',
    'NODATA type bitmap changed',
    'NSEC interval changed',
    'peer observation removed',
    'loaded assembly digest changed',
    'reused process',
)


def canonical_key(name):
    """RFC 4034 6.1: compare rootward labels first as unsigned, folded octets."""
    return canonical_labels([label.encode('ascii') for label in name.split('.')])


def canonical_labels(labels):
    return tuple(label.lower() for label in reversed(labels))


def check_canonical_oracle():
    # The RFC 4034 6.1 worked example includes case folding, prefix order,
    # and octets on either side of ASCII '*'. Keep this independent of Hickory.
    names = [
        [b'example'], [b'a', b'example'],
        [b'yljkjljk', b'a', b'example'], [b'Z', b'a', b'example'],
        [b'zABC', b'a', b'EXAMPLE'], [b'z', b'example'],
        [b'\x01', b'z', b'example'], [b'*', b'z', b'example'],
        [b'\x80', b'z', b'example'],
    ]
    require(names == sorted(names, key=canonical_labels),
            'RFC 4034 canonical-order oracle failed')


def nsec_proofs(authorities, scenario):
    proofs = []
    for record in authorities:
        if record.kind != 47:
            continue
        data = record.data
        labels = []
        offset = 0
        while True:
            require(offset < len(data), 'negative-proof NSEC next name truncated')
            length = data[offset]
            offset += 1
            if length == 0:
                break
            require(0 < length <= 63 and offset + length <= len(data),
                    'negative-proof NSEC next name is compressed or malformed')
            label = data[offset:offset + length]
            require(label.isascii() and b'.' not in label,
                    'negative-proof NSEC next name has unexpected label')
            labels.append(label.decode('ascii').lower())
            offset += length
        next_name = '.'.join(labels)
        types = set()
        while offset < len(data):
            require(offset + 2 <= len(data), 'negative-proof NSEC bitmap truncated')
            window, length = data[offset:offset + 2]
            offset += 2
            require(1 <= length <= 32 and offset + length <= len(data),
                    'negative-proof NSEC bitmap malformed')
            for byte_index, octet in enumerate(data[offset:offset + length]):
                types.update(window * 256 + byte_index * 8 + bit
                             for bit in range(8) if octet & (0x80 >> bit))
            offset += length
        expected_types = {2, 6, 46, 47, 48}
        if scenario == 'wrong_nodata_bitmap':
            expected_types.add(1)
        require(record.owner == 'lab.example.com' and types == expected_types,
                'negative-proof NSEC owner or type bitmap differs')
        if scenario in ('nodata', 'bad_denial', 'wrong_nodata_bitmap'):
            require(next_name == 'ns.lab.example.com'
                    and (1 in types) is (scenario == 'wrong_nodata_bitmap')
                    and 5 not in types,
                    'negative-proof NODATA oracle disagrees')
        elif scenario == 'wrong_nxdomain_interval':
            require(next_name == 'a.lab.example.com'
                    and canonical_key(record.owner) < canonical_key(next_name)
                    < canonical_key('absent.lab.example.com')
                    and canonical_key(record.owner) < canonical_key('*.lab.example.com')
                    < canonical_key(next_name),
                    'negative-proof signed NXDOMAIN interval did not contradict the reply')
        else:
            owner = canonical_key(record.owner)
            end = canonical_key(next_name)
            require(next_name == 'z.lab.example.com'
                    and owner < canonical_key('absent.lab.example.com') < end
                    and owner < canonical_key('*.lab.example.com') < end,
                    'negative-proof NXDOMAIN canonical interval disagrees')
        proofs.append({'owner': record.owner, 'next': next_name, 'types': sorted(types)})
    return proofs


def expected_reply(scenario, phase, reply):
    valid = scenario in ('nodata', 'nxdomain')
    cd = phase == 'checking_disabled'
    nxdomain = scenario in ('nxdomain', 'bad_nxdomain')
    rcode = 3 if nxdomain else 0
    if not valid and not cd:
        rcode = 2
    authority_types = [6, 46, 47, 46] if valid or cd else []
    ede = [] if valid else [{'code': 6, 'text': 'Attack detected! lab.example.com NSEC IN'}]
    require(reply['rcode'] == rcode and reply['ad'] is valid and reply['cd'] is cd
            and reply['answers'] == []
            and reply['authority'] == [
                {'name': 'lab.example.com', 'type': kind, 'ttl': 60}
                for kind in authority_types
            ]
            and reply['signatures'] == ([
                {'covered': 6, 'algorithm': 15}, {'covered': 47, 'algorithm': 15}
            ] if authority_types else [])
            and reply['ede'] == ede and reply['peer_queries'] == 8,
            'negative-proof pinned reference outcome differs')


def packet(row, query, index, inputs, trial):
    name = trial.get('name', inputs['name'])
    ident = inputs['first_id'] + index
    labels = b''.join(bytes([len(label)]) + label.encode('ascii') for label in name.split('.'))
    question = labels + b'\x00' + struct.pack('!HH', 1, 1)
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0x8000, 0)
    request = struct.pack('!6H', ident, 0x100 | (0x10 if query['cd'] else 0), 1, 0, 0, 1)
    require(bytes.fromhex(row['query_hex']) == request + question + opt,
            'negative-proof client query differs from pinned input')
    wire = bytes.fromhex(row['response_hex'])
    require(len(wire) >= 12 + len(question) and wire[12:12 + len(question)] == question,
            'negative-proof reply question changed')
    wire_id, flags, count = struct.unpack_from('!HHH', wire)
    require(wire_id == ident and count == 1 and flags & 0x8000
            and flags & 0xF == row['rcode'] and bool(flags & 0x20) is row['ad']
            and bool(flags & 0x10) is row['cd'] is query['cd']
            and row['id'] == ident and row['phase'] == query['phase'],
            'negative-proof header observation differs from wire')
    answers, authorities, additional = record_sections(wire)
    require([record.kind for record in answers] == row['answers'],
            'negative-proof answer observation differs from wire')
    observed_authority = [
        {'name': record.owner, 'type': record.kind, 'ttl': record.ttl}
        for record in authorities
    ]
    require(observed_authority == row['authority'],
            'negative-proof authority observation differs from wire')
    require(len(additional) == 1 and additional[0].kind == 41
            and additional[0].ttl == 0x8000,
            'negative-proof OPT or DO flag changed')
    _, ede = report_text([], [(record.kind, record.ttl, record.data) for record in additional])
    require(ede == row['ede'], 'negative-proof EDE observation differs from wire')
    signatures = []
    for record in authorities:
        if record.kind == 46:
            require(len(record.data) >= 18, 'negative-proof signature truncated')
            covered, algorithm = struct.unpack_from('!HB', record.data)
            signatures.append({'covered': covered, 'algorithm': algorithm})
    proofs = nsec_proofs(authorities, trial['scenario'])
    return {
        'id': ident, 'phase': query['phase'], 'rcode': row['rcode'],
        'ad': row['ad'], 'cd': row['cd'], 'answers': row['answers'],
        'authority': observed_authority, 'signatures': signatures, 'nsec': proofs,
        'ede': ede, 'peer_queries': row['peer_queries'],
    }


def compare(first, second, inputs):
    require(inputs['case'] == 'S05-VALIDATION-002'
            and inputs['record_authorities'] is True
            and [(row['scenario'], row['validation']) for row in inputs['trials']] == [
                ('nodata', True), ('bad_denial', True),
                ('nxdomain', True), ('bad_nxdomain', True)]
            and [(row['phase'], row['cd']) for row in inputs['queries']] == [
                ('cold', False), ('warm', False), ('checking_disabled', True),
                ('checked_after_cd', False)],
            'negative-proof input matrix changed')
    runs = []
    processes = set()
    provenance = None
    expected = expected_assemblies(inputs)
    for captures in (first, second):
        require(len(captures) == len(inputs['trials']), 'negative-proof trial count changed')
        trials = []
        for ((header, rows), peer), trial in zip(captures, inputs['trials'], strict=True):
            process = header['process']
            require(type(process) is int and process > 0 and process not in processes,
                    'negative-proof capture reused process')
            processes.add(process)
            loaded = {record['identity'].split(', ', 1)[0]: record['sha256']
                      for record in header['assemblies']}
            require(len(header['assemblies']) == 4 and loaded == expected,
                    'negative-proof loaded assembly digest differs')
            observed = {field: header[field] for field in ('assemblies', 'culture', 'observation_ms')}
            if provenance is None:
                provenance = observed
            require(observed == provenance and observed['culture'] == 'en-US'
                    and observed['observation_ms'] == inputs['observation_ms'],
                    'negative-proof provenance changed')
            require((header['scenario'], header['validation']) == (trial['scenario'], True)
                    and len(rows) == len(inputs['queries']),
                    'negative-proof scenario or packet count changed')
            replies = [packet(row, query, index, inputs, trial)
                       for index, (row, query) in enumerate(zip(rows, inputs['queries'], strict=True))]
            for reply in replies:
                expected_reply(trial['scenario'], reply['phase'], reply)
            require(peer and any(row['name'] == trial.get('name', inputs['name']) + '.'
                                 and row['type'] == 1 for row in peer)
                    and all(row['source'] == '127.0.0.1' for row in peer)
                    and replies[-1]['peer_queries'] == len(peer)
                    and all(a['peer_queries'] <= b['peer_queries']
                            for a, b in zip(replies, replies[1:])),
                    'negative-proof peer observation differs from phases')
            trials.append({'scenario': trial['scenario'], 'name': trial.get('name', inputs['name']),
                           'replies': replies, 'peer': peer})
        runs.append(trials)
    require(same_record(runs[0], runs[1]), 'negative-proof independent observations differ')
    return {'provenance': provenance, 'trials': runs[0]}


def negative_controls(first, second, inputs):
    bad_ad = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_ad[0][0][1][0]['response_hex'])
    wire[3] ^= 0x20
    bad_ad[0][0][1][0]['response_hex'] = wire.hex()
    bad_authority = copy.deepcopy(second)
    bad_authority[0][0][1][0]['authority'].pop()
    bad_nodata = copy.deepcopy(second)
    nodata_wire = bytearray.fromhex(bad_nodata[0][0][1][0]['response_hex'])
    nodata_nsec = next(record for record in record_sections(nodata_wire)[1] if record.kind == 47)
    bitmap_octet = nodata_nsec.offset + len(nodata_nsec.data) - 7
    require(nodata_wire[bitmap_octet] == 0x22,
            'negative-proof control expected NODATA NSEC bitmap')
    nodata_wire[bitmap_octet] |= 0x40  # Add A, contradicting A NODATA.
    bad_nodata[0][0][1][0]['response_hex'] = nodata_wire.hex()
    bad_interval = copy.deepcopy(second)
    nxdomain_wire = bytearray.fromhex(bad_interval[2][0][1][0]['response_hex'])
    nsec = next(record for record in record_sections(nxdomain_wire)[1] if record.kind == 47)
    require(nxdomain_wire[nsec.offset:nsec.offset + 2] == b'\x01z',
            'negative-proof control expected one-label NSEC successor')
    nxdomain_wire[nsec.offset + 1] = ord('a')
    bad_interval[2][0][1][0]['response_hex'] = nxdomain_wire.hex()
    bad_peer = copy.deepcopy(second)
    bad_peer[0][1].pop()
    bad_digest = copy.deepcopy(second)
    bad_digest[0][0][0]['assemblies'][0]['sha256'] = '0' * 64
    faults = (
        (bad_ad, 'header observation differs'),
        (bad_authority, 'authority observation differs'),
        (bad_nodata, 'owner or type bitmap differs'),
        (bad_interval, 'canonical interval disagrees'),
        (bad_peer, 'peer observation differs'),
        (bad_digest, 'loaded assembly digest differs'),
        (first, 'reused process'),
    )
    for label, (bad, expected) in zip(CONTROLS, faults, strict=True):
        try:
            compare(first, bad, inputs)
        except ValueError as error:
            require(expected in str(error), f'wrong rejection for {label}: {error}')
        else:
            raise ValueError(f'negative-proof control accepted: {label}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    check_canonical_oracle()
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    runs = read_trials(args.run, inputs)
    report = compare(*runs, inputs)
    negative_controls(*runs, inputs)
    report['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    report['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-negative-proof-comparison.json').write_text(
        json.dumps(report, indent=2) + '\n')
    print(f"{len(report['trials'])} signed-negative trials agreed; {len(CONTROLS)} controls rejected")


if __name__ == '__main__':
    main()
