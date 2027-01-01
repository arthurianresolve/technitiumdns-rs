"""Select a complete S03 cohort without changing the source-bound collectors."""

import json
import os
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
PREVIOUS = ROOT / 'evidence/s03/current-refresh-68dc24e0'
SELECTOR = 'evidence/s03/current-cohort.json'
COHORT_FILES = (
    'build.json', 'inventory.json.gz', 'summary.json', 'mapping-dispositions.json',
    'release-scope-mapping.json', 'release-scope-summary.json',
    'multi-interface-udp.json', 'client-admission-cli.json', 'listener-socket.json',
    'http-physical.json', 'ecs-maximum-copies.json', 'quiescence-copies.json',
)


def current_cohort(root=ROOT, candidate=None):
    """Select a complete published or staged cohort without changing the selector."""
    if candidate is None:
        candidate = os.environ.get('TDNS_S03_COHORT')
    if candidate is None:
        record = json.loads((root / SELECTOR).read_bytes())
    else:
        record = {'schema': 1, 'folder': candidate}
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
