"""Replay the source-bound native HTTPS FIN cohort without granting acceptance."""

import hashlib
import json
from pathlib import Path

from compare_native_doh_fin import verify as verify_cohort
from compare_policy_lists import require

ROOT = Path(__file__).resolve().parents[2]
COHORT = ROOT / 'evidence/s05/native-doh-fin-ca372bd6'
PINS = {'execution.json': '4505e1ceb37bb86c6eff2a8d8d2904d6c61d930a5693bf354c741a42768908ad', 'reference.json': 'b2cbf4ef225b1601329ae037b0b720031e59a6a8f04b4f1f8b687e6f6f6f3b4b', 'comparison.json': '27e163c300c46071e6e8c09255852416e1a81d0c27de9a1ff34011471d0889b7'}
CORRECTED = ROOT / 'evidence/s05/native-doh-fin-43209121'
CORRECTED_PINS = {'execution.json': '3d28f1a83eb99827d15d645ce1793acc73870b93196866387e2bfd66aded2850', 'reference.json': '9e37733b11308ab0f939528de898ec5dddcd589e275f48c5491681c2e46ae63e', 'comparison.json': 'cd889d439a91199559326f986d334e46a29395a802f869e08e8be70eaaf9ff8e'}


def verify_publication(cohort, pins, *, current):
    for name, digest in pins.items():
        require(hashlib.sha256((cohort / name).read_bytes()).hexdigest() == digest,
                f'native FIN publication digest differs: {name}')
    result = verify_cohort(cohort, current=current)
    require(result == json.loads((cohort / 'comparison.json').read_bytes()),
            'native FIN comparison differs')
    return result


def require_corrected_origin(result):
    require(len(result['upstream_comparisons']) == 4,
            'native HTTPS origin comparison set differs')
    for row in result['upstream_comparisons']:
        require(set(row['original_authorities']) == set(row['rust_authorities'])
                == {'peer.lab.example.com:8854'},
                'native HTTPS non-default origin authority differs')


def verify_corrected(*, current=True):
    result = verify_publication(CORRECTED, CORRECTED_PINS, current=current)
    require_corrected_origin(result)
    return result


def verify(*, current=True):
    historical = verify_publication(COHORT, PINS, current=False)
    if current:
        return verify_corrected()
    return historical


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
