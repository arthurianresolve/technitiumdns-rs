#!/usr/bin/env python3
"""Replay the current DoH FIN comparison against independently frozen originals."""

import hashlib
import json
from pathlib import Path

from compare_doh_fin import verify as verify_cohort
from compare_policy_lists import require

ROOT = Path(__file__).resolve().parents[2]
COHORT = ROOT / 'evidence/s05/doh-fin-comparison-bc8be5d9'
PREVIOUS = ROOT / 'evidence/s05/doh-fin-comparison-4d5426ec'
PINS = {
    'execution.json': '5df0935b7dc47368bca4547e5fb9aca4d6e0d689a1d947b75be7e6b23704c925',
    'comparison.json': '53106fc4daf34bdfd973bb298527bb686813a7686bce8877a29a7d99847a66b9',
}


def check_publication(cohort, pins, *, current):
    for name, digest in pins.items():
        require(hashlib.sha256((cohort / name).read_bytes()).hexdigest() == digest,
                f'FIN publication digest differs: {name}')
    metadata = json.loads((cohort / 'execution.json').read_text())
    qualification = metadata['rust_qualification']
    require(hashlib.sha256((ROOT / qualification['record']).read_bytes()).hexdigest()
            == qualification['record_sha256'], 'FIN Rust qualification digest differs')
    result = verify_cohort(cohort, current=current)
    require(result == json.loads((cohort / 'comparison.json').read_text()),
            'FIN comparison result differs')
    return result


def verify():
    result = check_publication(COHORT, PINS, current=True)
    check_publication(PREVIOUS, {
        'execution.json': '3f6fbd5d08d0f18f49826bed4cf324fe80cc9c88350ffd7b10887f5a62b82039',
        'comparison.json': '53106fc4daf34bdfd973bb298527bb686813a7686bce8877a29a7d99847a66b9',
    }, current=False)
    return result


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
