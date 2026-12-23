"""Audit broad-expiry wire, independent proofs, timing and actual route settings."""

import argparse
import json
from pathlib import Path

from audit_short_source_ecs import audit_capture, audit_trial as audit_shared
from broad_expiry_routes_case import ROOT, load_spec, workload
from replay_resolver_service import require
from verify_broad_expiry_routes import FOLDER, POSITIONS, validate


def audit_trial(row, folder, role, position):
    spec = workload(load_spec(), row['family'], row['kind'], position == 'legacy')
    parent = json.loads((ROOT / spec['parent_reference']).read_bytes()) if position == 'legacy' else None
    audit_shared(row, folder, role, position, spec=spec, parent_record=parent, signed_peer=row['validating'])
    events = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
    clients = [(index, event) for index, event in enumerate(events) if event['event'] == 'client-exchange']
    waits = [(index, event) for index, event in enumerate(events) if event['event'] == 'expiry-wait']
    require(len(waits) == 1, 'broad-expiry raw wait witness missing')
    index, witness = waits[0]
    require(clients[1][0] < index < clients[2][0] and
            type(witness['started_ns']) is type(witness['ended_ns']) is int and witness['started_ns'] > 0 and
            witness['wait_ms'] == (witness['ended_ns'] - witness['started_ns']) // 1_000_000 == row['replies'][2]['expiry_wait_ms'] and
            witness['wait_ms'] >= spec['wait_before_lookup_ms'], 'broad-expiry actual monotonic wait or ordering differs')
    for (prefix, _), reply in zip(clients, row['replies'], strict=True):
        require(sum(event['event'] == 'peer-exchange' for event in events[:prefix]) == reply['peer_queries'],
                'broad-expiry raw prefix work count differs')
    fixture, = [event for event in events if event['event'] == 'fixture-public']
    mode = {'udp': 'udp', 'tcp': 'tcp', 'dot': 'tls', 'doh': 'https'}[row['transport']]
    if role == 'original':
        config = json.loads((folder / 'inputs.json').read_bytes())
        peer = ('https://peer.lab.example.com:8854/dns-query (127.0.0.11:8854)' if row['transport'] == 'doh' else
                'peer.lab.example.com:8854 (127.0.0.11:8854)' if row['transport'] == 'dot' else '127.0.0.11:8854')
        require(config['max_source'] == spec['clients'][str(row['family'])]['maximum'] and config['ecs_family'] == row['family'] and
                config['name'] == spec['name'][:-1] and config['zone'] == spec['zone'][:-1] and config['peer'] == peer and
                config['transport'] == mode and config['trials'][0]['validation'] is row['validating'],
                'broad-expiry actual original route settings differ')
        require((folder.parent / 'source/Program.cs').read_text().count('server.ServeStale = false;') == 1,
                'broad-expiry compiled original did not disable stale service')
    else:
        config = json.loads((folder / 'resolver.json').read_bytes())
        require(len(config['views']) == 1 and config['views'][0]['clients'] == ('0.0.0.0/0' if row['family'] == 4 else '::/0') and
                config['limits'] == {f"max_ecs_v{row['family']}": spec['clients'][str(row['family'])]['maximum'], 'stale_secs': 0},
                'broad-expiry actual native view, cap or stale setting differs')
        view = config['views'][0]
        target = view['default'] if position == 'default' else view['rules'][0]['target'] if position == 'conditional' else view['forwarders'][0]['target']
        require(target['ecs'] is True and target['validate'] is row['validating'] and
                target['fixture_key'] == list(bytes.fromhex(fixture['anchor_hex'])) and target['mode'] == mode and
                target['address'] == '127.0.0.11:8854' and
                target.get('tls_name') == (spec['tls_name'] if row['transport'] in ('dot', 'doh') else None),
                'broad-expiry actual native target, validation or trust differs')
        if position != 'default':
            require(view['default']['address'] == '127.0.0.12:8854' and view['default']['validate'] is False,
                    'broad-expiry actual default fallback differs')
            if position == 'conditional':
                require(view['rules'][0]['domains'] == [spec['zone'][:-1]], 'broad-expiry actual conditional domain differs')
            else:
                require(view['forwarders'][0]['name'] == 'blue' and view['rules'][0]['domains'] == [spec['zone'][:-1], 'rule-control.test'] and
                        view['rules'][0]['target'] == view['default'], 'broad-expiry actual named binding or competing rule differs')


def audit(raw_root, folder=FOLDER):
    count = 0
    for role, positions in (('original', ['legacy', *POSITIONS]), ('stock', POSITIONS), ('observer', POSITIONS)):
        for position in positions:
            record = json.loads((folder / f'{role}-{position}.json').read_bytes())
            validate(record, role, position)
            count += audit_capture(record, raw_root / f'broad-expiry-{role}-{position}', audit_trial)
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw_root', type=Path)
    args = parser.parse_args()
    print(audit(args.raw_root), 'broad-expiry route trials independently audited.')
