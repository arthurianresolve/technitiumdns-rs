"""Audit held-query ordering, no-early-reply witnesses and private direct-state sidecars."""

import argparse
import json
from pathlib import Path

from audit_short_source_ecs import audit_trial as audit_shared_trial, audit_capture
from expired_short_source_case import load_spec, parent, workload
from replay_resolver_service import require
from verify_expired_short_source import FOLDER, validate, validate_hold_events
from verify_short_source_ecs import validate as validate_live


def audit_trial(row, folder, role, position, *, recipe=None):
    spec = recipe if recipe is not None else workload(load_spec(), row['family'], row['kind'], position == 'legacy')
    _, reference = parent()
    audit_shared_trial(row, folder, role, position, spec=spec, parent_record=reference, signed_peer=row['validating'])
    events = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
    validate_hold_events(row, events)
    if role != 'original':
        config = json.loads((folder / 'resolver.json').read_bytes())
        require(config['limits'] == {f'max_ecs_v{row["family"]}': spec['clients'][str(row['family'])]['maximum'],
                'stale_secs': spec['stale_window'], 'stale_wait_ms': spec['refresh_wait_ms'],
                'client_ms': spec['native_client_ms'], 'worker_ms': spec['native_worker_ms']},
                'expired native actual capacity/deadline settings differ')


def audit(raw_root, folder=FOLDER):
    live = json.loads((folder / 'live-parent-controls.json').read_bytes())
    validate_live(live, 'original', 'legacy')
    count = audit_capture(live, raw_root / 'short-source-refactor-original-legacy')
    for role, positions in (('original', ['legacy', *load_spec()['positions']]),
                            ('stock', load_spec()['positions']), ('observer', load_spec()['positions'])):
        for position in positions:
            record = json.loads((folder / f'{role}-{position}.json').read_bytes())
            validate(record, role, position)
            count += audit_capture(record, raw_root / f'expired-short-source-{role}-{position}', audit_trial)
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw_root', type=Path)
    args = parser.parse_args()
    print(audit(args.raw_root), 'expiry and refactor trials independently audited against retained raw data.')
