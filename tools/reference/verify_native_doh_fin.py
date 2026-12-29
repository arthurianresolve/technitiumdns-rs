"""Replay the source-bound native HTTPS FIN cohort without granting acceptance."""

import hashlib
import json
from pathlib import Path

from compare_native_doh_fin import verify as verify_cohort
from compare_policy_lists import require

ROOT = Path(__file__).resolve().parents[2]
COHORT = ROOT / 'evidence/s05/native-doh-fin-ca372bd6'
PINS = {'execution.json': '4505e1ceb37bb86c6eff2a8d8d2904d6c61d930a5693bf354c741a42768908ad', 'reference.json': 'b2cbf4ef225b1601329ae037b0b720031e59a6a8f04b4f1f8b687e6f6f6f3b4b', 'comparison.json': '27e163c300c46071e6e8c09255852416e1a81d0c27de9a1ff34011471d0889b7'}


def verify(*, current=True):
    for name, digest in PINS.items():
        require(hashlib.sha256((COHORT / name).read_bytes()).hexdigest() == digest,
                f'native FIN publication digest differs: {name}')
    result = verify_cohort(COHORT, current=current)
    require(result == json.loads((COHORT / 'comparison.json').read_bytes()),
            'native FIN comparison differs')
    return result


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
