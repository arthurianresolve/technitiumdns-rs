#!/usr/bin/env python3
"""Freeze stable Q022 observations only after two original process runs agree."""

import argparse
import copy
import hashlib
import json
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_capture(path):
    metadata, *cases = (json.loads(row) for row in path.read_text().splitlines())
    return metadata, cases


def compare(first, second, inputs):
    left, first_cases = first
    right, second_cases = second
    require(left['process'] != right['process'], 'capture did not use independent processes')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    require(provenance == {key: value for key, value in right.items() if key != 'process'}, 'process provenance drift')
    require(len(provenance['assemblies']) == 4 and provenance['culture'] == 'en-US', 'incomplete process provenance')
    for results in (first_cases, second_cases):
        require([row['variant'] for row in results] == list(inputs['variants']), 'missing, repeated or unexpected variant')
        for row in results:
            digest = hashlib.sha256(inputs['variants'][row['variant']].encode()).hexdigest()
            require(row['case_id'] == inputs['case'] and row['feed_sha256'] == digest, 'case input mismatch')
            require([item['name'] for item in row['observations']] == inputs['queries'], 'incomplete membership observations')
    require(first_cases == second_cases, 'reference observations differ')
    return {'provenance': provenance, 'variants': first_cases}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f'reference-{capture}.jsonl') for capture in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    result = compare(first, second, inputs)
    modified = copy.deepcopy(second)
    mixed = next(row for row in modified[1] if row['variant'] == 'mixed')
    mixed['core']['blocked'].remove('plain.lab.example.com')
    for control, expected in ((modified, 'reference observations differ'), (first, 'independent processes')):
        try:
            compare(first, control, inputs)
        except ValueError as error:
            require(expected in str(error), f'control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'negative control accepted: {expected}')
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = ['removed parsed marker', 'duplicated process']
    (args.run / 'comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"{len(result['variants'])} matching variants in processes {first[0]['process']} and {second[0]['process']}")


if __name__ == '__main__':
    main()
