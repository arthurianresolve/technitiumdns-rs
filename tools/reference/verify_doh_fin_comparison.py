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
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s05/doh-fin-comparison-6e772bdb'
PRE_DNSCRYPT_OWNERSHIP_PINS = {
    'execution.json': 'aefd05ba792dcbae5b98259c42fb230fbbd7ab6a6cdcd157754ec1e08e4c08a6',
    'comparison.json': '53106fc4daf34bdfd973bb298527bb686813a7686bce8877a29a7d99847a66b9',
}
PRE_PERSISTENCE = ROOT / 'evidence/s05/doh-fin-comparison-97b09ef5'
PRE_PERSISTENCE_PINS = {
    'execution.json': 'aecbf1bc82c442be7080666fabec0b43dcc9920d9e81b2ae4d2786d8c2aaa2b2',
    'comparison.json': '53106fc4daf34bdfd973bb298527bb686813a7686bce8877a29a7d99847a66b9',
}
PRE_NATIVE_QUIC = ROOT / 'evidence/s05/doh-fin-comparison-83de0832'
PRE_NATIVE_QUIC_PINS = {
    'execution.json': '6e813b9210a4b8e4b588196a56d94c006c1adcd11a2098439078209db99a0fcd',
    'comparison.json': '53106fc4daf34bdfd973bb298527bb686813a7686bce8877a29a7d99847a66b9',
}
PRE_REPORT_TEST = ROOT / 'evidence/s05/doh-fin-comparison-6dff0228'
PRE_REPORT_TEST_PINS = {
    'execution.json': '3d8349d4c220194c25ec4da47d55f9d64dc9cea3e4fe51c1048a9f3a1194eb56',
    'comparison.json': '53106fc4daf34bdfd973bb298527bb686813a7686bce8877a29a7d99847a66b9',
}
PRE_INDEXED_CACHE = ROOT / 'evidence/s05/doh-fin-comparison-b142287c'
PRE_INDEXED_CACHE_PINS = {
    'execution.json': 'a12bddf222340d8da3428afa30ccbd136db7a05296f9091ee12d57dc94aedef9',
    'comparison.json': '53106fc4daf34bdfd973bb298527bb686813a7686bce8877a29a7d99847a66b9',
}
COHORT = ROOT / 'evidence/s05/doh-fin-comparison-3972c64f'
PINS = {
    'execution.json': 'c00c27ef5f68c87997596536359e94baf9985944c212ed0e015b4a2e94c7eb86',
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
    check_publication(PRE_INDEXED_CACHE, PRE_INDEXED_CACHE_PINS, current=False)
    check_publication(PRE_REPORT_TEST, PRE_REPORT_TEST_PINS, current=False)
    check_publication(PRE_NATIVE_QUIC, PRE_NATIVE_QUIC_PINS, current=False)
    check_publication(PRE_PERSISTENCE, PRE_PERSISTENCE_PINS, current=False)
    check_publication(PRE_DNSCRYPT_OWNERSHIP, PRE_DNSCRYPT_OWNERSHIP_PINS, current=False)
    check_publication(PRE_DOH_BODY, PRE_DOH_BODY_PINS, current=False)
    check_publication(PREVIOUS, {
        'execution.json': '3f6fbd5d08d0f18f49826bed4cf324fe80cc9c88350ffd7b10887f5a62b82039',
        'comparison.json': '53106fc4daf34bdfd973bb298527bb686813a7686bce8877a29a7d99847a66b9',
    }, current=False)
    return result


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
