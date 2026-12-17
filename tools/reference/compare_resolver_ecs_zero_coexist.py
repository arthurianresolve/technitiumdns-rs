#!/usr/bin/env python3
"""Compare pinned cache observations for global and source-zero ECS entries."""

import argparse
import copy
import hashlib
import json
from pathlib import Path

from compare_policy_lists import read_capture, require
from compare_resolver_ecs import validate_provenance


ROOT = Path(__file__).resolve().parents[2]
CONTROLS = [
    'selected answer changed',
    'stored entry removed',
    'query ECS changed',
    'selected scope changed',
    'loaded assembly digest changed',
    'reused process',
]
CASE_IDS = [
    f'{order}-{source}'
    for order in ('special-first', 'global-first', 'special-only', 'global-only')
    for source in ('zero', 'ordinary')
]


def validate_rows(rows, inputs):
    scenarios = inputs['scenarios']
    require([case['id'] for case in scenarios] == CASE_IDS, 'ECS zero-coexist input membership changed')
    require(len(rows) == len(scenarios), 'ECS zero-coexist result membership changed')
    require(inputs['case'] == 'S05-ECS-001' and inputs['max_source'] == 32,
            'ECS zero-coexist case or maximum changed')
    comparisons = []
    for offset, (row, case) in enumerate(zip(rows, scenarios, strict=True)):
        order, query_kind = case['id'].rsplit('-', 1)
        query_address, query_source = ('0.0.0.0', 0) if query_kind == 'zero' else ('198.51.100.0', 24)
        require(case['query'] == {'address': query_address, 'source': query_source},
                'ECS zero-coexist query input changed')
        entries = case['entries']
        require(len(entries) == (1 if order.endswith('only') else 2),
                'ECS zero-coexist entry input count changed')
        kinds = [(entry['source'], entry['scope'], entry['address'], entry['answer'])
                 for entry in entries]
        special = (0, 32, '0.0.0.0', '192.0.2.10')
        global_scope = (24, 0, '198.51.100.0', '192.0.2.20')
        expected_kinds = {
            'special-first': [special, global_scope],
            'global-first': [global_scope, special],
            'special-only': [special],
            'global-only': [global_scope],
        }[order]
        require(kinds == expected_kinds, 'ECS zero-coexist entry input changed')
        require(
            row['id'] == case['id']
            and row['query_id'] == inputs['first_id'] + offset
            and row['query_address'] == query_address
            and row['query_source'] == query_source
            and row['query_ecs'] == f'[IPv4 {query_source} 0 {query_address}]',
            'ECS zero-coexist query ECS changed',
        )
        original_answer = entries[-1]['answer']
        require(row['entries'] == [{
            'scope': '0.0.0.0/0', 'address': original_answer, 'expired': False,
        }], 'ECS zero-coexist stored entry differs')
        require(
            row['selected_address'] == original_answer
            and row['selected_scope'] == 0
            and type(row['selected_ttl']) is int
            and row['selected_ttl'] == inputs['ttl'],
            'ECS zero-coexist selected answer, scope or TTL differs',
        )
        global_entry = next((entry for entry in entries if entry['scope'] == 0), None)
        special_entry = next((entry for entry in entries if entry['scope'] == 32), None)
        rfc_entry = global_entry or (special_entry if query_source == 0 else None)
        rfc_answer = rfc_entry['answer'] if rfc_entry else None
        rfc_scope = rfc_entry['scope'] if rfc_entry else None
        comparisons.append({
            'id': case['id'],
            'original_address': original_answer,
            'original_scope': 0,
            'original_retained_entries': 1,
            'rfc_address': rfc_answer,
            'rfc_scope': rfc_scope,
            'rfc_retained_entries': len(entries),
            'selection_deviation': original_answer != rfc_answer,
            'scope_deviation': rfc_entry is not None and rfc_scope != 0,
            'retention_deviation': len(entries) != 1,
        })
    return comparisons


def compare(first, second, inputs):
    left, left_rows = first
    right, right_rows = second
    require(type(left['process']) is int and type(right['process']) is int
            and left['process'] > 0 and right['process'] > 0
            and left['process'] != right['process'],
            'ECS zero-coexist captures reused a process')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    validate_provenance(provenance, inputs)
    validate_provenance(other, inputs)
    require(provenance == other, 'ECS zero-coexist provenance differs')
    comparisons = validate_rows(left_rows, inputs)
    require(validate_rows(right_rows, inputs) == comparisons,
            'ECS zero-coexist second run differs')
    require(left_rows == right_rows, 'ECS zero-coexist observations differ')
    return {'provenance': provenance, 'rows': left_rows, 'comparisons': comparisons}


def negative_controls(first, second, inputs):
    mutations = []
    for label, field, value, message in [
        (CONTROLS[0], 'selected_address', '192.0.2.99', 'selected answer'),
        (CONTROLS[2], 'query_source', 16, 'query ECS changed'),
        (CONTROLS[3], 'selected_scope', 32, 'selected answer'),
    ]:
        changed = copy.deepcopy(second)
        changed[1][0][field] = value
        mutations.append((label, first, changed, message))
    removed = copy.deepcopy(second)
    removed[1][0]['entries'].clear()
    mutations.append((CONTROLS[1], first, removed, 'stored entry differs'))
    changed_first = copy.deepcopy(first)
    changed_second = copy.deepcopy(second)
    for changed in (changed_first, changed_second):
        changed[0]['assemblies'][0]['sha256'] = '0' * 64
    mutations.append((CONTROLS[4], changed_first, changed_second, 'loaded assembly digest differs'))
    mutations.append((CONTROLS[5], first, first, 'reused a process'))
    for label, left, right, message in mutations:
        try:
            compare(left, right, inputs)
        except ValueError as error:
            require(message in str(error), f'{label} failed for the wrong reason: {error}')
        else:
            raise ValueError(f'ECS zero-coexist control accepted: {label}')


def validate_reference(report, inputs, input_bytes):
    validate_provenance(report['provenance'], inputs)
    require(report['comparisons'] == validate_rows(report['rows'], inputs),
            'ECS zero-coexist stored comparison differs')
    require(report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'ECS zero-coexist input digest differs')
    require(report['controls_rejected'] == CONTROLS,
            'ECS zero-coexist comparator controls differ')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f'reference-{capture}.jsonl') for capture in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    report = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    report['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    report['controls_rejected'] = CONTROLS
    output = args.run / 'resolver-ecs-zero-coexist-comparison.json'
    output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{len(report['rows'])} ECS zero-coexist cases agreed in processes "
          f"{first[0]['process']} and {second[0]['process']}; "
          f'{len(CONTROLS)} controls rejected')


if __name__ == '__main__':
    main()
