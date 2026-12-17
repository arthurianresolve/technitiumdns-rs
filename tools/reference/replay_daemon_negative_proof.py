#!/usr/bin/env python3
"""Compare signed-negative daemon replies with the pinned original server."""

import json
import os
import struct
import sys

from compare_policy_lists import require
from compare_resolver_negative_proof import canonical_key, nsec_proofs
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


def compare():
    spec, reference = fixture('negative-proof')
    require(spec['case'] == 'S05-VALIDATION-002' and len(reference['trials']) == 4,
            'signed-negative fixture changed')
    for expected in reference['trials']:
        scenario, name = expected['scenario'], expected['name']
        with authority('validation', scenario, True) as (client, root, _):
            cold_queries = None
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
            if scenario in ('nxdomain', 'bad_nxdomain'):
                require(canonical_key('lab.example.com') < canonical_key(name)
                        < canonical_key('z.lab.example.com'),
                        'negative replay canonical interval changed')
            if os.environ.get('TDNS_NEGATIVE_TRACE') == '1':
                print(json.dumps(cold_queries, sort_keys=True))
            print(f'{scenario}: four replies matched, {len(cold_queries)} cold peer requests')


if __name__ == '__main__':
    require(len(sys.argv) == 4 and os.readlink('/proc/self/ns/net') != sys.argv[3],
            'signed-negative daemon replay requires an isolated network namespace')
    compare()
