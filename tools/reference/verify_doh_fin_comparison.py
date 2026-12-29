#!/usr/bin/env python3
"""Replay the current DoH FIN comparison against independently frozen originals."""

import hashlib
import json
from pathlib import Path

from compare_doh_fin import verify as verify_cohort
from compare_policy_lists import require

ROOT = Path(__file__).resolve().parents[2]
PRE_DOH_BODY = ROOT / 'evidence/s05/doh-fin-comparison-ca372bd6'
PREVIOUS = ROOT / 'evidence/s05/doh-fin-comparison-4d5426ec'
PRE_DOH_BODY_PINS = {
    'execution.json': '5e74ed63c32b2450012898f7d726b91fac0d5c4015bddd8bb18ca923a2ffc134',
    'comparison.json': '53106fc4daf34bdfd973bb298527bb686813a7686bce8877a29a7d99847a66b9',
}
COHORT = ROOT / 'evidence/s05/doh-fin-comparison-6e772bdb'
PINS = {
    'execution.json': 'aefd05ba792dcbae5b98259c42fb230fbbd7ab6a6cdcd157754ec1e08e4c08a6',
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
    check_publication(PRE_DOH_BODY, PRE_DOH_BODY_PINS, current=False)
    check_publication(PREVIOUS, {
        'execution.json': '3f6fbd5d08d0f18f49826bed4cf324fe80cc9c88350ffd7b10887f5a62b82039',
        'comparison.json': '53106fc4daf34bdfd973bb298527bb686813a7686bce8877a29a7d99847a66b9',
    }, current=False)
    return result


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
