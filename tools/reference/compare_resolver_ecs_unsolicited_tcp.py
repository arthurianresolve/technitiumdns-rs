#!/usr/bin/env python3
"""Compare independent original TCP-forwarder replies to unsolicited ECS."""

import argparse
import hashlib
import json
from pathlib import Path

from compare_policy_lists import read_capture
from compare_resolver_ecs_unsolicited import compare, negative_controls, CONTROLS


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f'reference-{capture}.jsonl')
                     for capture in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    path = 'DnsServer UDP/TCP Forwarder'
    result = compare(first, second, inputs, path)
    negative_controls(first, second, inputs, path)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-ecs-unsolicited-tcp-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"One TCP unsolicited ECS trial matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
