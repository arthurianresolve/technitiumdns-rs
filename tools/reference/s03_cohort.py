"""Select a complete S03 cohort without changing the source-bound collectors."""

import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
PREVIOUS = ROOT / 'evidence/s03/current-refresh-68dc24e0'
SELECTOR = 'evidence/s03/current-cohort.json'
COHORT_FILES = (
    'build.json', 'inventory.json.gz', 'summary.json', 'mapping-dispositions.json',
    'multi-interface-udp.json', 'client-admission-cli.json', 'listener-socket.json',
    'http-physical.json', 'ecs-maximum-copies.json', 'quiescence-copies.json',
)


def current_cohort(root=ROOT):
    """Reject an incomplete selection; the owning verifiers check its contents."""
    record = json.loads((root / SELECTOR).read_bytes())
    if (not isinstance(record, dict) or set(record) != {'schema', 'folder'}
            or type(record['schema']) is not int
            or record['schema'] != 1 or not isinstance(record['folder'], str)
            or not re.fullmatch(r'evidence/s03/current-refresh-[0-9a-f]{8}', record['folder'])):
        raise ValueError('invalid S03 cohort selector')
    folder = root / record['folder']
    missing = [name for name in COHORT_FILES if not (folder / name).is_file()]
    if missing:
        raise ValueError(f'incomplete S03 cohort: {", ".join(missing)}')
    return folder


CURRENT = current_cohort()
INVENTORY = CURRENT / 'inventory.json.gz'
ORDINARY = CURRENT / 'multi-interface-udp.json'
