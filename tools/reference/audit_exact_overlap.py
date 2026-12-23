"""Audit retained exact/overlap wire, trust, request preferences and configurations."""

import argparse
import json
from pathlib import Path

import dns.flags
import dns.message
from dns.rdatatype import A

from audit_short_source_ecs import audit_capture, audit_trial as audit_shared
from audit_route_settings import audit_route_settings
from exact_overlap_case import ROOT, load_spec, query_wire, workload
from replay_resolver_service import require
from verify_exact_overlap import FOLDER, cold_indices, validate


def audit_trial(row, folder, role, position):
    spec = workload(load_spec(), row['family'], row['kind'], position == 'legacy')
    # This parent has typed observations, not the old short-source wire schema.
    # Its historical comparison is separate; audit these new packets in full.
    audit_shared(row, folder, role, 'default' if position == 'legacy' else position,
                 spec=spec, signed_peer=row['validating'], query_builder=query_wire)
    events = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
    clients = [(i, e) for i, e in enumerate(events) if e['event'] == 'client-exchange']
    for (index, event), reply, step in zip(clients, row['replies'], spec['steps'], strict=True):
        require(sum(e['event'] == 'peer-exchange' for e in events[:index]) == reply['peer_queries'],
                'exact/overlap actual prefix work differs')
        query = dns.message.from_wire(bytes.fromhex(event['query_hex']))
        require(bool(query.flags & dns.flags.AD) is step.get('request_ad', False) and
                bool(query.ednsflags & dns.flags.DO) is step.get('want_do', spec['want_do']),
                'exact/overlap actual client AD/DO preference differs')
    leaves = [e for e in events if e['event'] == 'peer-exchange' and
              dns.message.from_wire(bytes.fromhex(e['query_hex'])).question[0].rdtype == A]
    for event, index in zip(leaves, cold_indices(spec, role), strict=True):
        step = spec['steps'][index]
        reply = dns.message.from_wire(bytes.fromhex(event['response_hex']))
        require(len(reply.answer[0]) == 1 and reply.answer[0][0].address == step['peer_answer'] and
                reply.answer[0].ttl == step['peer_ttl'], 'exact/overlap raw independent leaf differs')
    if row['kind'] == 'parent-overlap-wire':
        original = json.loads((ROOT / spec['parents']['overlap']['reference']).read_bytes())
        frozen = [r['peer'] for r in original['trial']['rows'] if r['peer']]
        exchanges = [e for e in events if e['event'] == 'peer-exchange']
        require(len(exchanges) == len(frozen) and all(e[k][4:] == p[k][4:]
                for e, p in zip(exchanges, frozen, strict=True) for k in ('query_hex', 'response_hex')),
                'exact/overlap original wire parent peer bytes differ')
    fixture, = [e for e in events if e['event'] == 'fixture-public']
    audit_route_settings(row, folder, role, position, spec, fixture)


def audit(raw_root, folder=FOLDER):
    count = 0
    positions = load_spec()['positions']
    for role, selected in (('original', ['legacy', *positions]), ('stock', positions), ('observer', positions)):
        for position in selected:
            record = json.loads((folder / f'{role}-{position}.json').read_bytes())
            validate(record, role, position)
            count += audit_capture(record, raw_root / f'exact-overlap-{role}-{position}', audit_trial)
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw_root', type=Path)
    args = parser.parse_args()
    print(audit(args.raw_root), 'exact/overlap query-form trials independently audited.')
