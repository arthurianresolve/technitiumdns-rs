"""Audit actual group/view traffic, independent signatures and IPv6 socket witnesses."""

import argparse
import hashlib
import json
from pathlib import Path

import dns.edns
import dns.message
from dns.rdatatype import A

from audit_route_settings import audit_route_settings
from audit_short_source_ecs import audit_capture, audit_trial as audit_shared
from overlap_views_case import app_identity, load_spec, query_wire, workload
from replay_resolver_service import require
from ecs_route_reports import paired_witnesses, route_reports
from verify_overlap_views import FOLDER, RUST_SHA, WITNESS_SHA, validate


def audit_trial(row, folder, role, position):
    spec=workload(load_spec(),row['family'],row['kind'],position=='legacy')
    audit_shared(row,folder,role,'default' if position=='legacy' else position,
                 spec=spec,signed_peer=row['validating'],query_builder=query_wire)
    events=[json.loads(line) for line in (folder/'raw.jsonl').read_text().splitlines()]
    listeners=[e for e in events if e['event']=='listener-ready']
    require(len(listeners)==2,'overlap-view actual listener observations missing')
    expected_family=2 if spec['upstream_family']==4 else 10
    for event,name in zip(listeners,('selected','fallback'),strict=True):
        key='primary' if name=='selected' else 'fallback'
        require(event==dict(event='listener-ready',peer=name,address=spec['upstream'][key],
                           port=spec['upstream'].get(key+'_port',8854),socket_family=expected_family,protocol=row['transport']),
                'overlap-view physical listener address, port or family differs')
    source='127.0.0.1' if spec['upstream_family']==4 else '::1'
    peers=[e for e in events if e['event']=='peer-exchange']
    require(all(e['source']==source for e in peers),'overlap-view actual packet source family differs')
    leaves=[e for e in peers if dns.message.from_wire(bytes.fromhex(e['query_hex'])).question[0].rdtype==A]
    indices=(0,1) if position=='legacy' else (0,2) if role=='original' else range(4)
    for event,index in zip(leaves,indices,strict=True):
        step=spec['steps'][index];reply=dns.message.from_wire(bytes.fromhex(event['response_hex']))
        require(reply.answer[0][0].address==step['peer_answer'] and reply.answer[0].ttl==step['peer_ttl'],
                'overlap-view independent raw leaf value differs')
    clients=[(i,e) for i,e in enumerate(events) if e['event']=='client-exchange']
    for (index,event),reported in zip(clients,row['replies'],strict=True):
        count=sum(e['event']=='peer-exchange' for e in events[:index])
        require(count==reported['peer_queries']==reported['peer_completed_exchanges'],
                'overlap-view raw prefix work differs')
    if role!='original' and position!='default':
        controls=[e for e in events if e['event']=='fallback-client']
        require([e['client_source'] for e in controls]==[r['client_source'] for r in row['route_controls']],
                'overlap-view route control lost its actual bound client')
    fixture,=[e for e in events if e['event']=='fixture-public']
    clients_config=None if role=='original' else ['0.0.0.0/0' if row['family']==4 else '::/0',
                     spec['view_clients'][1]+('/32' if row['family']==4 else '/128')]
    audit_route_settings(row,folder,role,'default' if position=='legacy' else position,spec,fixture,
                         view_clients=clients_config,original_app_sha=app_identity()['sha256'] if role=='original' else None)
    return dict(process=row['process'],raw_capture_sha256=row['raw_capture_sha256'],listeners=listeners,
                selected_sources=sorted({e['source'] for e in peers}),
                inputs_sha256=hashlib.sha256((folder/('inputs.json' if role=='original' else 'resolver.json')).read_bytes()).hexdigest())


def collect_endpoints(raw_root, folder=FOLDER):
    reports = route_reports(folder, RUST_SHA)
    count = 0
    observations = []
    for (role, position), record in reports.items():
        validate(record, role, position)

        def trial(row, path, selected_role, selected_position):
            witness = audit_trial(row, path, selected_role, selected_position)
            observations.append(dict(role=selected_role, position=selected_position,
                                     source_commit=record['source_commit'], witness=witness))

        count += audit_capture(record, raw_root / f'overlap-views-{role}-{position}', trial)
    return count, dict(schema=1, case=load_spec()['case'], schedule=load_spec()['schedule'], observations=observations)


def audit(raw_root, folder=FOLDER):
    count, record = collect_endpoints(raw_root, folder)
    expected = paired_witnesses(folder / 'upstream-sockets.json', 'observations', WITNESS_SHA)
    require(record == expected, 'overlap-view upstream socket export differs')
    return count


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('raw_root',type=Path);args=parser.parse_args()
    print(audit(args.raw_root),'overlap-view raw packet, signature, group, route and socket audits passed.')
