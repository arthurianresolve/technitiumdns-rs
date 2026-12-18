#!/usr/bin/env python3
"""Check the frozen semantic-denial projection without .NET or raw captures."""

import hashlib
import json
from pathlib import Path

from compare_policy_lists import require
from compare_resolver_negative_semantic import validate_reference


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-negative-semantic-inputs.json'
REFERENCE = ROOT / 'evidence/s05/resolver-negative-semantic-reference.json'


def main():
    input_bytes = INPUT.read_bytes()
    report = json.loads(REFERENCE.read_bytes())
    require(report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'signed semantic-denial reference input digest changed')
    validate_reference(json.loads(input_bytes), report)
    print('Reviewed semantic-denial reference: 2 trials, 8 replies, 7 controls')


if __name__ == '__main__':
    main()
