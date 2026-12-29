#!/usr/bin/env python3
"""Replay the current DoH FIN comparison against independently frozen originals."""

import hashlib
import json
from pathlib import Path

from compare_doh_fin import verify as verify_cohort
from compare_policy_lists import require

ROOT = Path(__file__).resolve().parents[2]
COHORT = ROOT / 'evidence/s05/doh-fin-comparison-2da0701a'
PINS = {
    'execution.json': 'a2eca3c3ef73cfbef488347936f79a526934bda69893fef6c4a023732a2d7156',
    'comparison.json': '53106fc4daf34bdfd973bb298527bb686813a7686bce8877a29a7d99847a66b9',
}


def verify():
    for name, digest in PINS.items():
        require(hashlib.sha256((COHORT / name).read_bytes()).hexdigest() == digest,
                f'FIN publication digest differs: {name}')
    metadata = json.loads((COHORT / 'execution.json').read_text())
    qualification = metadata['rust_qualification']
    require(hashlib.sha256((ROOT / qualification['record']).read_bytes()).hexdigest()
            == qualification['record_sha256'], 'FIN Rust qualification digest differs')
    result = verify_cohort(COHORT)
    require(result == json.loads((COHORT / 'comparison.json').read_text()),
            'FIN comparison result differs')
    return result


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
