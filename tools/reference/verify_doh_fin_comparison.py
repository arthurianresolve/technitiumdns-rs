#!/usr/bin/env python3
"""Replay the frozen explicit-route DoH FIN cohort and retain open diagnostics."""

import hashlib
import json
from pathlib import Path

from compare_doh_fin import verify as verify_cohort
from compare_policy_lists import require

ROOT = Path(__file__).resolve().parents[2]
COHORT = ROOT / 'evidence/s05/doh-fin-comparison-74dd6c9e'
PINS = {
    'execution.json': 'a66309d8bc417aadd673777321af34e651958ea7563e1524f5d53e152df3dd69',
    'comparison.json': '61b6a7a11b72ac516ac3fc2042babc1acced2cfa86be61a8c1c210220ba6b214',
}


def verify():
    for name, digest in PINS.items():
        require(hashlib.sha256((COHORT / name).read_bytes()).hexdigest() == digest,
                f'FIN publication digest differs: {name}')
    result = verify_cohort(COHORT)
    require(result == json.loads((COHORT / 'comparison.json').read_text()),
            'FIN comparison result differs')
    return result


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
