"""Independently audit public ECS, private-view assembly identity and refresh ordering."""

import argparse
import json
from pathlib import Path

from audit_short_source_ecs import audit_capture, audit_trial as audit_shared_trial, sha
from replay_resolver_service import require
from short_source_views_case import app_identity, load_spec, workload
from verify_short_source_ecs import validate as validate_parent
from verify_short_source_views import FOLDER, validate, validate_events


def audit_trial(row, folder, role, position, *, spec=None):
    if spec is None:
        spec = workload(load_spec(), row['family'], row['kind'])
    audit_shared_trial(row, folder, role, position, spec=spec, signed_peer=row['validating'])
    events = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
    validate_events(row, events)
    if role == 'original':
        require(sha(folder / 'bin/AdvancedForwardingApp.dll') == app_identity()['sha256'],
                'view raw app file does not match the loaded pinned assembly')
        inputs = json.loads((folder / 'inputs.json').read_bytes())
        require(inputs['view_clients'] == spec['view_clients'] and inputs['app_sha256'] == app_identity()['sha256'],
                'view original actual group clients or app pin differ')
    else:
        config = json.loads((folder / 'resolver.json').read_bytes())
        views = config['views']
        require(len(views) == 2 and views[0]['clients'] == ('0.0.0.0/0' if row['family'] == 4 else '::/0') and
                views[1]['clients'] == spec['view_clients'][1] + ('/32' if row['family'] == 4 else '/128') and
                {key: value for key, value in views[0].items() if key != 'clients'} ==
                {key: value for key, value in views[1].items() if key != 'clients'} and
                config['limits'] == {f'max_ecs_v{row["family"]}': spec['clients'][str(row['family'])]['maximum'],
                'stale_secs': spec['stale_window'], 'stale_wait_ms': spec['refresh_wait_ms'],
                'client_ms': spec['native_client_ms'], 'worker_ms': spec['native_worker_ms']},
                'view native actual isolation or stale/deadline settings differ')


def audit(raw_root, folder=FOLDER):
    parent = json.loads((folder / 'original-parent.json').read_bytes())
    validate_parent(parent, 'original', 'legacy')
    count = audit_capture(parent, raw_root / 'short-view-original-parent')
    for role in ('original', 'stock', 'observer'):
        for position in load_spec()['positions']:
            record = json.loads((folder / f'{role}-{position}.json').read_bytes())
            validate(record, role, position)
            count += audit_capture(record, raw_root / f'short-view-{role}-{position}', audit_trial)
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw_root', type=Path)
    args = parser.parse_args()
    print(audit(args.raw_root), 'cross-view trials audited against retained packets, state and actual configuration.')
