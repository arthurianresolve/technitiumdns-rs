"""Audit covered-client stale/fresh wire data and the exact held-refresh ordering."""

import argparse
import json
from pathlib import Path

from audit_short_source_ecs import audit_capture, audit_trial as audit_shared_trial
from audit_expired_short_source import audit_trial as audit_outside_trial
from expired_inside_case import load_spec, parent, workload
from replay_resolver_service import require
from verify_expired_inside import FOLDER, validate, validate_hold_events
from verify_short_source_ecs import validate as validate_live


def audit_trial(row, folder, role, position):
    if position == 'legacy':
        return audit_outside_trial(row, folder, role, position,
                                  recipe=workload(load_spec(), row['family'], row['kind'], True))
    spec = workload(load_spec(), row['family'], row['kind'])
    _, reference = parent()
    audit_shared_trial(row, folder, role, position, spec=spec, parent_record=reference, signed_peer=row['validating'])
    events = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
    validate_hold_events(row, events, role)
    if role != 'original':
        config = json.loads((folder / 'resolver.json').read_bytes())
        require(config['limits'] == {f'max_ecs_v{row["family"]}': spec['clients'][str(row['family'])]['maximum'],
                'stale_secs': spec['stale_window'], 'stale_wait_ms': spec['refresh_wait_ms'],
                'client_ms': spec['native_client_ms'], 'worker_ms': spec['native_worker_ms']},
                'inside actual native deadline/retention settings differ')


def audit(raw_root, folder=FOLDER):
    live = json.loads((folder / 'live-parent-controls.json').read_bytes())
    validate_live(live, 'original', 'legacy')
    count = audit_capture(live, raw_root / 'inside-copy-original-live')
    for role, positions in (('original', ['legacy', *load_spec()['positions']]),
                            ('stock', load_spec()['positions']), ('observer', load_spec()['positions'])):
        for position in positions:
            record = json.loads((folder / f'{role}-{position}.json').read_bytes())
            validate(record, role, position)
            count += audit_capture(record, raw_root / f'inside-source-{role}-{position}', audit_trial)
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw_root', type=Path)
    args = parser.parse_args()
    print(audit(args.raw_root), 'covered-client, mutable-trust and direct-link capture trials audited.')
