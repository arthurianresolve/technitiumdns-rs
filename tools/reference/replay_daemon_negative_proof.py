#!/usr/bin/env python3
"""Compare signed-negative daemon replies with the pinned original server."""

import json
import os
from pathlib import Path
import struct
import sys

from compare_policy_lists import require
from compare_resolver_negative_proof import canonical_key, nsec_proofs
from compare_resolver_negative_semantic import validate_reference as validate_semantic_reference
from compare_resolver_validation import same_record
from policy_report_wire import record_sections, report_text
from replay_daemon_dnssec import authority, observations
from replay_resolver_service import fixture, question


def exchange(client, spec, scenario, name, index, checking_disabled):
    ident = spec['first_id'] + index
    opt = struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0x8000, 0)
    header = struct.pack('!6H', ident, 0x110 if checking_disabled else 0x100,
                         1, 0, 0, 1)
    qwire = question({'name': name})
    client.send(header + qwire + opt)
    wire = client.recv(4096)
    wire_id, flags = struct.unpack_from('!HH', wire)
    require(wire_id == ident and flags & 0x8000
            and wire[12:12 + len(qwire)] == qwire,
            'negative replay reply ID, QR or question changed')
    answers, authorities, additional = record_sections(wire)
    require(len(additional) == 1 and additional[0].kind == 41
            and additional[0].ttl == 0x8000, 'negative replay OPT or DO changed')
    _, ede = report_text([], [(r.kind, r.ttl, r.data) for r in additional])
    signatures = []
    for record in authorities:
        if record.kind == 46:
            require(len(record.data) >= 18, 'negative replay RRSIG truncated')
            covered, algorithm = struct.unpack_from('!HB', record.data)
            signatures.append({'covered': covered, 'algorithm': algorithm})
    return {
        'id': wire_id, 'rcode': flags & 15, 'ad': bool(flags & 0x20),
        'cd': bool(flags & 0x10), 'answers': [r.kind for r in answers],
        'authority': [{'name': r.owner, 'type': r.kind, 'ttl': r.ttl}
                      for r in authorities],
        'signatures': signatures, 'nsec': nsec_proofs(authorities, scenario),
        'ede': ede,
    }


def control_cd_read(client, spec, scenario, name, rcode, next_name, a_present):
    ident = spec['first_id'] + 2
    opt = struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0x8000, 0)
    qwire = question({'name': name})
    client.send(struct.pack('!6H', ident, 0x110, 1, 0, 0, 1) + qwire + opt)
    wire = client.recv(4096)
    wire_id, flags = struct.unpack_from('!HH', wire)
    answers, authorities, additional = record_sections(wire)
    require(wire_id == ident and flags & 0x8000 and flags & 0x10
            and not flags & 0x20 and flags & 15 == rcode
            and not answers and [record.kind for record in authorities] == [6, 46, 47, 46]
            and len(additional) == 1 and additional[0].kind == 41,
            'signed denial control was not visible to a CD client')
    _, ede = report_text([], [(r.kind, r.ttl, r.data) for r in additional])
    require(len(ede) == 1 and ede[0]['code'] == 6,
            'signed denial CD diagnostic changed')
    signatures = [struct.unpack_from('!HB', record.data) for record in authorities
                  if record.kind == 46]
    require(signatures == [(6, 15), (47, 15)],
            'signed denial control lost its SOA or NSEC signature')
    nsec = authorities[2].data
    prefix = question({'name': next_name})[:-4]
    require(nsec.startswith(prefix) and len(nsec) > len(prefix) + 2,
            'signed denial control NSEC successor changed')
    bitmap = nsec[len(prefix):]
    require(bitmap[0] == 0 and 1 <= bitmap[1] <= 32
            and len(bitmap) >= bitmap[1] + 2
            and bool(bitmap[2] & 0x40) is a_present,
            'signed denial control NSEC A bitmap changed')
    return {
        'id': wire_id, 'rcode': flags & 15, 'ad': bool(flags & 0x20),
        'cd': bool(flags & 0x10), 'answers': [record.kind for record in answers],
        'authority': [{'name': record.owner, 'type': record.kind, 'ttl': record.ttl}
                      for record in authorities],
        'signatures': [{'covered': covered, 'algorithm': algorithm}
                       for covered, algorithm in signatures],
        'nsec': nsec_proofs(authorities, scenario), 'ede': ede,
    }


def compare():
    spec, reference = fixture('negative-proof')
    require(spec['case'] == 'S05-VALIDATION-002' and len(reference['trials']) == 4,
            'signed-negative fixture changed')
    ordinary = []
    for expected in reference['trials']:
        scenario, name = expected['scenario'], expected['name']
        with authority('validation', scenario, True) as (client, root, _):
            cold_queries = None
            replies = []
            for index, (query, original) in enumerate(zip(
                    spec['queries'], expected['replies'], strict=True)):
                actual = exchange(client, spec, scenario, name, index, query['cd'])
                expected_reply = {key: value for key, value in original.items()
                                  if key in actual}
                require(same_record(actual, expected_reply),
                        f'{scenario} {query["phase"]}: {actual} != {expected_reply}')
                trace = observations(root)
                if cold_queries is None:
                    cold_queries = trace
                    require(cold_queries and len(cold_queries) <= 12
                            and all(row['source'] == '127.0.0.22'
                                                for row in cold_queries)
                            and sum(row['type'] == 1 and row['name'] == name + '.'
                                    for row in cold_queries) == 1,
                            f'{scenario} cold peer trace changed: {cold_queries}')
                require(trace == cold_queries,
                        f'{scenario} warm or CD query reached peer: {trace}')
                replies.append(dict(phase=query['phase'], **actual))
            if scenario in ('nxdomain', 'bad_nxdomain'):
                require(canonical_key('lab.example.com') < canonical_key(name)
                        < canonical_key('z.lab.example.com'),
                        'negative replay canonical interval changed')
            ordinary.append({'scenario': scenario, 'name': name,
                             'replies': replies, 'peer': cold_queries})
            if os.environ.get('TDNS_NEGATIVE_TRACE') == '1':
                print(json.dumps(cold_queries, sort_keys=True))
            print(f'{scenario}: four replies matched, {len(cold_queries)} cold peer requests')

    semantic_spec, semantic_reference = fixture('negative-semantic')
    validate_semantic_reference(semantic_spec, semantic_reference)
    # This synthetic peer signs the same apex NSEC RRset as the valid
    # NXDOMAIN case, but its successor is before the absent owner. A valid
    # signature alone cannot establish that the queried name is absent.
    require(canonical_key('lab.example.com') < canonical_key('a.lab.example.com')
            < canonical_key('absent.lab.example.com'),
            'wrong-interval control lost its independent canonical ordering')
    # The second control advertises A at the exact owner while claiming
    # NODATA for A. Both NSEC fields are signed by the valid child key.
    semantic = []
    for (scenario, name, rcode, next_name, a_present), original in zip((
            ('wrong_nodata_bitmap', 'lab.example.com', 0,
             'ns.lab.example.com', True),
            ('wrong_nxdomain_interval', 'absent.lab.example.com', 3,
             'a.lab.example.com', False)),
            semantic_reference['trials'], strict=True):
        require(original['scenario'] == scenario and original['name'] == name
                and original['replies'][0]['rcode'] == rcode
                and original['replies'][0]['ad'] is True
                and original['replies'][0]['ede'][0]['code'] == 12,
                f'{scenario} frozen original cold outcome changed')
        with authority('validation', scenario, True) as (client, root, _):
            invalid = exchange(client, semantic_spec, scenario, name, 0, False)
            trace = observations(root)
            require(invalid['rcode'] == 2 and not invalid['ad']
                    and not invalid['answers'] and not invalid['authority']
                    and len(invalid['ede']) == 1 and invalid['ede'][0]['code'] == 12
                    and trace and sum(row['type'] == 1 and row['name'] == name + '.'
                                      for row in trace) == 1,
                    f'{scenario} signed denial was accepted: {invalid}, {trace}')
            warm = exchange(client, semantic_spec, scenario, name, 1, False)
            require(warm['rcode'] == 2 and not warm['ad']
                    and not warm['answers'] and not warm['authority']
                    and len(warm['ede']) == 1 and warm['ede'][0]['code'] == 12
                    and observations(root) == trace,
                    f'{scenario} warm checked read or peer work changed')
            cd = control_cd_read(client, semantic_spec, scenario, name, rcode, next_name, a_present)
            require(observations(root) == trace,
                    f'{scenario} CD read reached the peer')
            checked = exchange(client, semantic_spec, scenario, name, 3, False)
            require(checked['rcode'] == 2 and not checked['ad']
                    and not checked['answers'] and not checked['authority']
                    and len(checked['ede']) == 1 and checked['ede'][0]['code'] == 12
                    and observations(root) == trace,
                    f'{scenario} checked read after CD accepted the denial')
            replies = [invalid, warm, cd, checked]
            semantic.append({'scenario': scenario, 'name': name,
                             'replies': [dict(phase=query['phase'], **reply)
                                         for query, reply in zip(semantic_spec['queries'], replies,
                                                                 strict=True)],
                             'peer': trace})
            print(f'{scenario}: SERVFAIL without AD, {len(trace)} cold peer requests')
    return {'case': spec['case'], 'ordinary': ordinary, 'semantic': semantic}


if __name__ == '__main__':
    require(len(sys.argv) in (4, 5) and os.readlink('/proc/self/ns/net') != sys.argv[3],
            'signed-negative daemon replay requires an isolated network namespace')
    report = compare()
    if len(sys.argv) == 5:
        Path(sys.argv[4]).write_text(json.dumps({'process': os.getpid(), **report}, indent=2) + '\n')
