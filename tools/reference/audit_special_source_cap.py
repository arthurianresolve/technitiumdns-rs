"""Use the common raw auditor for source inference and explicit capped-client queries."""

import argparse
import json
from pathlib import Path

from audit_short_source_ecs import audit_capture, audit_trial as audit_shared
from special_source_cap_case import ROOT, load_spec, query_wire, workload
from replay_resolver_service import require
from verify_special_source_cap import FOLDER, POSITIONS, validate


def audit_trial(row, folder, role, position):
    spec = workload(load_spec(),row['family'],row['kind'],position == 'legacy')
    parent = None
    if position == 'legacy':
        original = json.loads((ROOT/spec['parents'][row['kind']]['reference']).read_bytes())
        parent = dict(trial=dict(rows=[dict(peer=p) for p in original['trial']['peers']]))
    audit_shared(row,folder,role,position,spec=spec,parent_record=parent,signed_peer=row['validating'],
                 query_builder=query_wire,client_ecs='absent' if spec['mode'] == 'inferred' else 'required')
    events=[json.loads(line) for line in (folder/'raw.jsonl').read_text().splitlines()]
    clients=[index for index,event in enumerate(events) if event['event']=='client-exchange']
    for index,reply in zip(clients,row['replies'],strict=True):
        require(sum(event['event']=='peer-exchange' for event in events[:index])==reply['peer_queries'],
                'source/cap raw prefix work count differs')
    fixture,=[event for event in events if event['event']=='fixture-public']
    mode={'udp':'udp','tcp':'tcp','dot':'tls','doh':'https'}[row['transport']]
    if role=='original':
        config=json.loads((folder/'inputs.json').read_bytes())
        peer=('https://peer.lab.example.com:8854/dns-query (127.0.0.11:8854)' if row['transport']=='doh' else
              'peer.lab.example.com:8854 (127.0.0.11:8854)' if row['transport']=='dot' else '127.0.0.11:8854')
        require(config['max_source']==spec['maximum'] and config['ecs_family']==row['family'] and
                config['name']==spec['name'][:-1] and config['zone']==spec['zone'][:-1] and config['peer']==peer and
                config['transport']==mode and config['trials'][0]['validation'] is row['validating'],
                'source/cap actual original settings differ')
    else:
        config=json.loads((folder/'resolver.json').read_bytes())
        require(len(config['views'])==1 and config['views'][0]['clients']==('0.0.0.0/0' if row['family']==4 else '::/0') and
                config['limits']=={f"max_ecs_v{row['family']}":spec['maximum']},'source/cap actual native view or cap differs')
        view=config['views'][0]
        target=view['default'] if position=='default' else view['rules'][0]['target'] if position=='conditional' else view['forwarders'][0]['target']
        require(target['ecs'] is True and target['validate'] is row['validating'] and
                target['fixture_key']==list(bytes.fromhex(fixture['anchor_hex'])) and target['mode']==mode and
                target['address']=='127.0.0.11:8854' and
                target.get('tls_name')==(spec['tls_name'] if row['transport'] in ('dot','doh') else None),
                'source/cap actual native target, validation or trust differs')
        if position!='default':
            require(view['default']['address']=='127.0.0.12:8854' and view['default']['validate'] is False,
                    'source/cap actual fallback differs')
            if position=='conditional':require(view['rules'][0]['domains']==[spec['zone'][:-1]],'source/cap actual conditional domain differs')
            else:require(view['forwarders'][0]['name']=='blue' and view['rules'][0]['domains']==[spec['zone'][:-1],'rule-control.test'] and
                         view['rules'][0]['target']==view['default'],'source/cap actual named binding differs')


def audit(raw_root,folder=FOLDER):
    count=0
    for role,positions in (('original',['legacy',*POSITIONS]),('stock',POSITIONS),('observer',POSITIONS)):
        for position in positions:
            record=json.loads((folder/f'{role}-{position}.json').read_bytes());validate(record,role,position)
            count+=audit_capture(record,raw_root/f'special-source-cap-{role}-{position}',audit_trial)
    return count


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('raw_root',type=Path);args=parser.parse_args()
    print(audit(args.raw_root),'combined source/cap route trials independently audited.')
