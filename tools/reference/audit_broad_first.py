"""Audit held arrivals, publication windows, packets, signatures and settings."""

import argparse
import json
from pathlib import Path

from audit_route_settings import audit_route_settings
from audit_short_source_ecs import audit_capture, audit_trial as audit_shared
from broad_first_case import ROOT, load_spec, parent_for, query_wire, workload
from broad_first_order import observe, validate_orders
from replay_resolver_service import require
from verify_broad_first import FOLDER, validate


def audit_trial(row, folder, role, position):
    spec = workload(load_spec(), row['family'], row['kind'], position == 'legacy')
    audit_shared(row, folder, role, 'default' if position == 'legacy' else position,
                 spec=spec, signed_peer=row['validating'], query_builder=query_wire)
    events = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
    witness = observe(events, row, spec, role)
    if position == 'legacy':
        _, parent = parent_for(load_spec(), row['family'])
        frozen = [r['peer'] for r in parent['trial']['rows'] if r['peer']]
        observed = [e for e in events if e['event'] == 'peer-exchange']
        require(len(observed) == len(frozen) and all(e[key][4:] == p[key][4:] for e, p in zip(observed, frozen, strict=True)
                                                   for key in ('query_hex', 'response_hex')),
                'broad-first original common peer packets differ')
    # The independent fixture must carry its declared values as well as a
    # valid signature: the initial pilot exposed a broad/narrow alias error.
    import dns.message
    from dns.rdatatype import A

    leaves = [e for e in events if e['event'] == 'peer-exchange' and
              dns.message.from_wire(bytes.fromhex(e['query_hex'])).question[0].rdtype == A]
    for event, step in zip(leaves, spec['steps'][:2], strict=True):
        reply = dns.message.from_wire(bytes.fromhex(event['response_hex']))
        require(len(reply.answer[0]) == 1 and reply.answer[0][0].address == step['peer_answer'] and
                reply.answer[0].ttl == step['peer_ttl'], 'broad-first raw fixture leaf identity differs')
    fixture, = [e for e in events if e['event'] == 'fixture-public']
    audit_route_settings(row, folder, role, position, spec, fixture)
    return witness


def collect_orders(raw_root, folder=FOLDER):
    captures = {}
    orders = []
    count = 0
    positions = load_spec()['positions']
    for role, selected in (('original', ['legacy', *positions]), ('stock', positions), ('observer', positions)):
        for position in selected:
            capture = json.loads((folder / f'{role}-{position}.json').read_bytes())
            validate(capture, role, position)
            captures[role, position] = capture
            name = 'broad-first-original-legacy-fixed' if position == 'legacy' else f'broad-first-{role}-{position}'
            def trial(row, path, selected_role, selected_position):
                witness = audit_trial(row, path, selected_role, selected_position)
                orders.append(dict(role=role, position=position, source_commit=capture['source_commit'], witness=witness))
            count += audit_capture(capture, raw_root / name, trial)
    record = dict(schema=1, case=load_spec()['case'], schedule=load_spec()['schedule'], orders=orders)
    validate_orders(record, captures)
    return count, record


def audit(raw_root, folder=FOLDER):
    count, record = collect_orders(raw_root, folder)
    require(record == json.loads((folder / 'publication-order.json').read_bytes()), 'broad-first raw order export differs')
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw_root', type=Path)
    args = parser.parse_args()
    print(audit(args.raw_root), 'broad-first wire, trust, held-order and settings audits passed.')
