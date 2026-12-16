#!/usr/bin/env python3
"""Compare pinned Advanced Blocking group selection across independent processes."""

import argparse
import copy
import hashlib
import json
from pathlib import Path

from compare_policy_lists import read_capture, require


def validate_selectors(results, inputs):
    expected = [(snapshot, query['id']) for snapshot in inputs['snapshots'] for query in inputs['queries']]
    require([(row['snapshot'], row['id']) for row in results] == expected, 'selector case IDs changed')
    groups = set(inputs['client_rules'].values()) | {rule['group'] for rule in inputs['listener_rules']}
    for row in results:
        group = row['group']
        require(group is None or group in groups, 'unexpected group')
        expected_reports = [] if group is None or row['allowed'] else [
            f'source=advanced-blocking-app; group={group}; domain=policy.lab.example.com'
        ]
        require(row['reports'] == expected_reports, 'selected group and wire attribution disagree')


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(left['process'] != right['process'], 'capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    require(provenance == {key: value for key, value in right.items() if key != 'process'}, 'process provenance drift')
    validate_selectors(first_rows, inputs)
    validate_selectors(second_rows, inputs)
    require(first_rows == second_rows, 'original group observations differ')
    return {'provenance': provenance, 'selections': first_rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f'reference-{capture}.jsonl') for capture in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    result = compare(first, second, inputs)
    changed = copy.deepcopy(second)
    row = next(row for row in changed[1] if row['reports'])
    groups = sorted(set(inputs['client_rules'].values()) | {rule['group'] for rule in inputs['listener_rules']})
    row['group'] = next(group for group in groups if group != row['group'])
    for control, expected in ((changed, 'wire attribution disagree'), (first, 'independent processes')):
        try:
            compare(first, control, inputs)
        except ValueError as error:
            require(expected in str(error), f'control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'negative control accepted: {expected}')
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = ['changed selected group with unchanged TXT response', 'duplicated process']
    (args.run / 'advanced-select-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"{len(result['selections'])} selector cases matched in processes {first[0]['process']} and {second[0]['process']}")


if __name__ == '__main__':
    main()
