"""Audit independent source-zero view wires, actual expiry and physical route settings."""

import argparse
import hashlib
import json
from pathlib import Path

import dns.edns
import dns.message
from dns.rdatatype import A

from audit_route_settings import audit_route_settings
from audit_short_source_ecs import audit_capture, audit_trial as audit_shared
from replay_resolver_service import require
from short_source_views_case import app_identity
import verify_source_zero_views as evidence
from ecs_route_reports import paired_witnesses, route_reports


def audit_trial(row, folder, role, position):
    spec = evidence.case.workload(evidence.case.load_spec(), row['family'], row['kind'])
    audit_shared(row, folder, role, position, spec=spec, signed_peer=row['validating'],
                 query_builder=evidence.case.query_wire)
    events = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
    listeners = [e for e in events if e['event'] == 'listener-ready']
    require(len(listeners) == 2, 'source-zero view actual listener missing')
    for event, name in zip(listeners, ('selected', 'fallback'), strict=True):
        key = 'primary' if name == 'selected' else 'fallback'
        require(event == dict(event='listener-ready', peer=name, address=spec['upstream'][key],
                port=spec['upstream'].get(key + '_port', 8854), socket_family=2 if spec['upstream_family'] == 4 else 10,
                protocol=row['transport']), 'source-zero view actual socket family or endpoint differs')
    source = '127.0.0.1' if spec['upstream_family'] == 4 else '::1'
    peers = [e for e in events if e['event'] == 'peer-exchange']
    require(all(e['source'] == source for e in peers), 'source-zero view actual upstream source differs')
    leaves = [e for e in peers if dns.message.from_wire(bytes.fromhex(e['query_hex'])).question[0].rdtype == A]
    indices = ([0, 2] + ([8] if spec['expired_class'] == 'zero' else [])) if role == 'original' else (
        list(range(4)) + ([11] if spec['expired_class'] == 'cover' else []))
    for event, index in zip(leaves, indices, strict=True):
        query = dns.message.from_wire(bytes.fromhex(event['query_hex']))
        reply = dns.message.from_wire(bytes.fromhex(event['response_hex']))
        step = spec['steps'][index]
        require(reply.answer[0][0].address == step['peer_answer'] and reply.answer[0].ttl == step['peer_ttl'],
                'source-zero view independent peer value or TTL differs')
        subnets = [o for o in query.options if o.otype == dns.edns.ECS]
        require([(o.address, o.srclen, o.scopelen) for o in subnets] == ([] if role == 'original' else
                [(step['address'], step['source'], 0)]), 'source-zero view actual address-free/capped request differs')
        expected = [] if not subnets else [(subnets[0].address, subnets[0].srclen, step['peer_scope'])]
        require([(o.address, o.srclen, o.scopelen) for o in reply.options] == expected,
                'source-zero view independent reply scope differs')
    clients = [(i, e) for i, e in enumerate(events) if e['event'] == 'client-exchange']
    for (index, event), reported in zip(clients, row['replies'], strict=True):
        count = sum(e['event'] == 'peer-exchange' for e in events[:index])
        require(count == reported['peer_queries'] == reported['peer_completed_exchanges'],
                'source-zero view raw work at client reply differs')
    waits = [(i, e) for i, e in enumerate(events) if e['event'] == 'expiry-wait']
    require(len(waits) == 1, 'source-zero view actual expiry observation missing or repeated')
    wait_index, wait = waits[0]
    require(
            clients[7][0] < wait_index < clients[8][0] and
            wait['expired_view'] == spec['expired_view'] and wait['expired_class'] == spec['expired_class'] and
            spec['short_ttl'] * 1000 + spec['expiry_margin_ms'] <= wait['since_prime_ms'] <= spec['maximum_expiry_ms'] and
            0 <= wait['wait_ms'] <= wait['since_prime_ms'], 'source-zero view actual expiry window differs')
    fixture, = [e for e in events if e['event'] == 'fixture-public']
    clients_config = ['0.0.0.0/0' if row['family'] == 4 else '::/0',
                      spec['view_clients'][1] + ('/32' if row['family'] == 4 else '/128')]
    audit_route_settings(row, folder, role, position, spec, fixture, view_clients=clients_config,
                         original_app_sha=app_identity()['sha256'] if role == 'original' else None)
    if role == 'original':
        identity, = [e['value'] for e in events if e['event'] == 'identity']
        require(identity['serveStale'] is False, 'source-zero view actual original stale policy differs')
    else:
        require(json.loads((folder / 'resolver.json').read_bytes())['limits']['stale_secs'] == 0,
                'source-zero view actual native stale policy differs')
        if position != 'default':
            require([e['client_source'] for e in events if e['event'] == 'fallback-client'] ==
                    [r['client_source'] for r in row['route_controls']], 'source-zero view bound route control differs')
    return dict(process=row['process'], raw_capture_sha256=row['raw_capture_sha256'], listeners=listeners,
                selected_sources=sorted({e['source'] for e in peers}), stale_policy='disabled', expiry=wait,
                inputs_sha256=hashlib.sha256((folder / ('inputs.json' if role == 'original' else 'resolver.json')).read_bytes()).hexdigest())


def collect(raw_root, roles=('original', 'stock', 'observer'), folder=evidence.FOLDER):
    reports = route_reports(folder, evidence.RUST_SHA, legacy=False)
    observations = []
    for role in roles:
        for position in evidence.case.load_spec()['positions']:
            record = reports[role, position]
            evidence.validate(record, role, position)
            def audit(row, path, selected_role, selected_position):
                observations.append(dict(role=role, position=position, source_commit=record['source_commit'],
                                         witness=audit_trial(row, path, selected_role, selected_position)))
            audit_capture(record, raw_root / f'source-zero-views-{role}-{position}', audit)
    return dict(schema=1, case=evidence.case.load_spec()['case'], schedule=evidence.case.load_spec()['schedule'],
                observations=observations)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw_root', type=Path)
    result = collect(parser.parse_args().raw_root)
    require(result == paired_witnesses(evidence.FOLDER / 'lifecycle-witness.json', 'observations', evidence.WITNESS_SHA),
            'source-zero view lifecycle export differs from raw observations')
    print(len(result['observations']), 'source-zero view full raw/proof/socket/expiry trials audited.')
