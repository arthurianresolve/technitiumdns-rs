#!/usr/bin/env python3
"""Measure two compiled forwarding decisions with one pinned request per process."""

import argparse
import copy
import itertools
import json
import os
from pathlib import Path
import tempfile

from s03_recursion import BRANCH_VALUES, FLAGS, ROOT, TOOLCHAIN, environment, expect_rejection, run, sha, verify_digest


SOURCE = ROOT / 'crates/tdns-policy/src/forwarding.rs'
INDEX_SOURCE = ROOT / 'crates/tdns-policy/src/forwarding/index.rs'
TEST = ROOT / 'crates/tdns-engine/tests/forwarding.rs'
INPUT = ROOT / 'evidence/s04/forwarding-route-decisions-inputs.json'
REFERENCE = ROOT / 'evidence/s04/forwarding-route-decisions-reference.json'
TEST_NAME = 's04_route_decisions_match_reference'
SUPPRESSION = 'S04-ROUTE.suppress'
PRECEDENCE = 'S04-ROUTE.precedence'
SOURCES = {SUPPRESSION: SOURCE, PRECEDENCE: INDEX_SOURCE}
CONDITIONS = {
    SUPPRESSION: ('targets.is_empty()', 'rule.as_ref() == "*"', 'locally_served()'),
    PRECEDENCE: ('candidate_name.len() > previous_name.len()',
                 'candidate_name.len() == previous_name.len()', 'previous_name.starts_with("*.")'),
}
CASES = (
    ('S04-ROUTE-001', 'catch-all/remote', SUPPRESSION, 'FTF', False),
    ('S04-ROUTE-002', 'catch-all/local', SUPPRESSION, 'FTT', True),
    ('S04-ROUTE-003', 'empty-catch-all/remote', SUPPRESSION, 'T--', True),
    ('S04-ROUTE-004', 'exact/local', SUPPRESSION, 'FF-', False),
    ('S04-ROUTE-005', 'longer/remote', PRECEDENCE, 'T--', True),
    ('S04-ROUTE-006', 'shorter/remote', PRECEDENCE, 'FF-', False),
    ('S04-ROUTE-007', 'equal-wildcard/remote', PRECEDENCE, 'FTT', True),
    ('S04-ROUTE-008', 'equal-exact/remote', PRECEDENCE, 'FTF', False),
)


def input_digests():
    files = (SOURCE, INDEX_SOURCE, TEST, INPUT, REFERENCE, ROOT / 'Cargo.lock', Path(__file__).resolve(),
             ROOT / 'tools/decision-coverage/s03_recursion.py')
    return {str(path.relative_to(ROOT)): sha(path) for path in files}


def source_coordinates():
    locations = {}
    for decision, bits in CONDITIONS.items():
        lines = SOURCES[decision].read_text().splitlines()
        locations[decision] = []
        for expression in bits:
            coordinate, = [(line, source.index(expression) + 1)
                           for line, source in enumerate(lines, 1) if expression in source]
            locations[decision].append(coordinate)
    return locations


def read_path(export, coordinates, decision):
    source = SOURCES[decision]
    functions = []
    for dataset in export['data']:
        for function in dataset['functions']:
            branches = [b for b in function['branches'] if tuple(b[:2]) in coordinates
                        and Path(function['filenames'][b[6]]) == source]
            if function['count'] and branches:
                functions.append((function, branches))
    if len(functions) != 1:
        raise ValueError('expected one instantiated forwarding decision')
    function, branches = functions[0]
    if (function['count'] != 1 or len(branches) != len(coordinates)
            or {tuple(b[:2]) for b in branches} != set(coordinates)):
        raise ValueError('forwarding branch mapping or invocation count differs')
    by_location = {tuple(b[:2]): tuple(b[4:6]) for b in branches}
    counts = [by_location[location] for location in coordinates]
    if any(count not in BRANCH_VALUES for count in counts):
        raise ValueError('forwarding condition evaluated more than once')
    path = ''.join(BRANCH_VALUES[count] for count in counts)
    # Both expressions short-circuit as A || (B && C).
    if (path[0] == '-' or (path[1] == '-') != (path[0] == 'T')
            or (path[2] == '-') != (path[1] != 'T')):
        raise ValueError('forwarding condition counts disagree with short-circuiting')
    outcome = path[0] == 'T' or path[2] == 'T'
    if decision == SUPPRESSION:
        returns = [r[4] for r in function['regions'] if r[0] == coordinates[0][0] + 1
                   and Path(function['filenames'][r[5]]) == source]
        if returns != [int(outcome)]:
            raise ValueError('route suppression body disagrees with the condition path')
    return function['name'], counts, path, outcome


def observed_dispatch(log, selector, reference):
    if f'test {TEST_NAME} ... ok' not in log.splitlines() or '1 passed; 0 failed' not in log:
        raise ValueError('no passing application observation')
    observations = [json.loads(line.removeprefix('forwarding-decision '))
                    for line in log.splitlines() if line.startswith('forwarding-decision ')]
    route = None
    if reference['routes'] is not None:
        route = {key: reference[key] for key in ('network', 'group', 'rule', 'routes')}
    expected = {'case': selector, 'dispatch': {'resolver_routes': [route],
                'local_checks': reference['local_checks'], 'rcode': 0, 'response_has_edns': False}}
    if observations != [expected]:
        raise ValueError('application observation differs from the pinned route and probe record')
    return observations[0]['dispatch']


def rule_inputs(inputs, snapshot, decision, observation, outcome):
    rules = inputs['snapshots'][snapshot]
    if decision == SUPPRESSION:
        if len(rules) != 1 or outcome != (observation['resolver_routes'] == [None]):
            raise ValueError('route suppression is not attributable to the selected test rule')
        return None
    if len(rules) != 2 or any(len(rule['domains']) != 1 or len(rule['forwarders']) != 1 for rule in rules):
        raise ValueError('precedence requires exactly two single-domain rules')
    prior, contender = (rule['domains'][0] for rule in rules)
    if not prior.isascii() or not contender.isascii():
        raise ValueError('precedence fixture must use ASCII domains')
    winner = rules[int(outcome)]
    named, = [entry for entry in inputs['forwarders'] if entry['name'] == winner['forwarders'][0]]
    route, = observation['resolver_routes']
    if (route['rule'] != winner['domains'][0]
            or [item['forwarder'] for item in route['routes']] != named['forwarderAddresses']):
        raise ValueError('observed resolver handoff disagrees with the precedence outcome')
    return {'prior': prior, 'contender': contender, 'condition_values': [
        len(contender) > len(prior), len(contender) == len(prior), prior.startswith('*.')]}


def pair(left, right, condition):
    if left['decision'] != right['decision']:
        return None
    if left['binary_sha256'] != right['binary_sha256'] or left['occurrence'] != right['occurrence']:
        raise ValueError('cannot pair different builds or decision occurrences')
    if (left['case'] == right['case'] or left['evaluation'] == right['evaluation']
            or left['outcome'] == right['outcome']):
        return None
    a, b = left['path'], right['path']
    if {a[condition], b[condition]} != {'T', 'F'}:
        return None
    completed = []
    for other in range(len(a)):
        if other == condition:
            continue
        if '-' in (a[other], b[other]):
            if left['decision'] != PRECEDENCE:
                return None
            first = left['rules']['condition_values'][other]
            second = right['rules']['condition_values'][other]
            if first != second or any(path[other] not in ('-', 'T' if first else 'F') for path in (a, b)):
                return None
            completed.append(other + 1)
        elif a[other] != b[other]:
            return None
    return {'decision': left['decision'], 'condition': condition + 1,
            'cases': [left['case'], right['case']], 'rule': 'unique-cause-compatible/forwarding-v1',
            'fixed_by_rule_stimulus': completed, 'verdict': 'eligible'}


def all_pairs(observations):
    return [result for left, right in itertools.combinations(observations, 2)
            for index in range(3) if (result := pair(left, right, index)) is not None]


def capture():
    directory = ROOT / '.reference'
    directory.mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='s04-forwarding.', dir=directory))
    print(f'Forwarding decision run directory {out}', flush=True)
    digests = input_digests()
    identity, _, _ = environment()
    env = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(out / 'target'),
               LLVM_PROFILE_FILE=str(out / 'build-%m-%p.profraw'))
    args = ('test', '--locked', '--offline', '-p', 'tdns-engine', '--test', 'forwarding')
    msrv_env = {key: value for key, value in os.environ.items() if key != 'TDNS_FORWARDING_DECISION_CASE'}
    (out / 'msrv.stdout').write_text(run('cargo', '+1.99.1', *args, TEST_NAME, '--', '--exact', env=msrv_env))
    build = run('cargo', f'+{TOOLCHAIN}', *args, '--no-run', '--message-format=json', env=env)
    (out / 'build.jsonl').write_text(build)
    binary, = [Path(row['executable']) for row in map(json.loads, build.splitlines())
               if row.get('executable') and row['target']['name'] == 'forwarding']
    artifacts = {}
    for case, selector, *_ in CASES:
        raw, stdout = (out / f'{case}.{ext}' for ext in ('profraw', 'stdout'))
        stdout.write_text(run(binary, '--exact', TEST_NAME, '--nocapture', env=dict(
            env, LLVM_PROFILE_FILE=str(raw), TDNS_FORWARDING_DECISION_CASE=selector)))
        artifacts[case] = {'profile': sha(raw), 'stdout': sha(stdout)}
    if input_digests() != digests:
        raise ValueError('forwarding source or evidence changed during collection')
    record = {'commit': run('git', 'rev-parse', 'HEAD').strip(), 'build': identity,
              'inputs': digests, 'binary': str(binary.relative_to(out)), 'binary_sha256': sha(binary),
              'artifacts': artifacts, 'msrv_sha256': sha(out / 'msrv.stdout')}
    (out / 'build-record.json').write_text(json.dumps(record, indent=2) + '\n')
    return out


def export_profile(llvm, binary, target, *profiles):
    run(llvm / 'llvm-profdata', 'merge', *profiles, '-o', target)
    return json.loads(run(llvm / 'llvm-cov', 'export', binary, f'-instr-profile={target}',
                          SOURCE, INDEX_SOURCE))


def replay(out):
    record = json.loads((out / 'build-record.json').read_text())
    identity, llvm, compiler = environment()
    if record['build'] != identity or record['inputs'] != input_digests():
        raise ValueError('forwarding compiler, collector or build inputs differ')
    binary = out / record['binary']
    verify_digest(binary, record['binary_sha256'], 'binary')
    verify_digest(out / 'msrv.stdout', record['msrv_sha256'], 'MSRV verdict')
    if f'test {TEST_NAME} ... ok' not in (out / 'msrv.stdout').read_text().splitlines():
        raise ValueError('missing passing MSRV route replay')
    fixtures = json.loads(INPUT.read_text())
    reference = json.loads(REFERENCE.read_text())
    if reference['input_sha256'] != sha(INPUT):
        raise ValueError('forwarding reference belongs to different inputs')
    expected = {f"{row['snapshot']}/{row['id']}": row for row in reference['observations']}
    coords = source_coordinates()
    replay_dir = Path(tempfile.mkdtemp(prefix='replay.', dir=out))
    observations, exports, raw_profiles, logs = [], [], [], []
    for case, selector, decision, expected_path, expected_outcome in CASES:
        raw, stdout = (out / f'{case}.{ext}' for ext in ('profraw', 'stdout'))
        verify_digest(raw, record['artifacts'][case]['profile'], case)
        verify_digest(stdout, record['artifacts'][case]['stdout'], case)
        export = export_profile(llvm, binary, replay_dir / f'{case}.profdata', raw)
        (replay_dir / f'{case}.coverage.json').write_text(json.dumps(export) + '\n')
        occurrence, counts, path, outcome = read_path(export, coords[decision], decision)
        if (path, outcome) != (expected_path, expected_outcome):
            raise ValueError(f'{case} forwarding branch path differs: {path} / {outcome}')
        log = stdout.read_text()
        dispatch = observed_dispatch(log, selector, expected[selector])
        rules = rule_inputs(fixtures, selector.split('/')[0], decision, dispatch, outcome)
        if rules and any(seen != '-' and (seen == 'T') != value for seen, value in zip(path, rules['condition_values'])):
            raise ValueError('precedence branch values disagree with the fixed rule inputs')
        observations.append({'case': case, 'input': selector, 'decision': decision, 'occurrence': occurrence,
                             'binary_sha256': record['binary_sha256'], 'evaluation': sha(raw),
                             'branch_counts_true_false': counts, 'path': path, 'outcome': outcome,
                             'application': dispatch, 'rules': rules})
        exports.append(export)
        raw_profiles.append(raw)
        logs.append(log)
    if len({item['evaluation'] for item in observations}) != len(CASES):
        raise ValueError('forwarding cases require distinct profile artifacts')
    pairs = all_pairs(observations)
    expected_pairs = {(SUPPRESSION, 3, ('001', '002')), (PRECEDENCE, 1, ('005', '006')),
                      (PRECEDENCE, 2, ('006', '007')), (PRECEDENCE, 3, ('007', '008'))}
    if {(item['decision'], item['condition'], tuple(case[-3:] for case in item['cases']))
            for item in pairs} != expected_pairs:
        raise ValueError('unexpected forwarding independence pairs')
    controls = negative_controls(llvm, compiler, binary, replay_dir, observations, exports, raw_profiles, logs, coords, expected)
    report = {'commit': record['commit'], 'build': identity, 'inputs': record['inputs'],
              'decisions': {key: {'source': str(SOURCES[key].relative_to(ROOT)), 'condition_order': bits,
                                  'coordinates': coords[key]} for key, bits in CONDITIONS.items()},
              'observations': observations, 'pairs': pairs, 'controls_rejected': controls,
              'open_conditions': {SUPPRESSION: [1, 2]},
              'scope': 'Only the two listed Rust expressions in this test build. Slice coverage remains open.'}
    result = replay_dir / 'observations.json'
    result.write_text(json.dumps(report, indent=2) + '\n')
    print(result)


def negative_controls(llvm, compiler, binary, directory, observations, exports, raw, logs, coords, expected):
    merged = export_profile(llvm, binary, directory / 'merged.profdata', *raw[:2])
    missing = copy.deepcopy(exports[3])
    target = coords[SUPPRESSION][2]
    for item in missing['data']:
        for function in item['functions']:
            if function['name'] == observations[3]['occurrence']:
                function['branches'] = [b for b in function['branches'] if tuple(b[:2]) != target]
    wrong_coordinates = [(line + 1000, col) for line, col in coords[SUPPRESSION]]
    failed_log = logs[0].replace(' ... ok', ' ... FAILED')
    wrong_build = dict(observations[1], binary_sha256=sha(compiler))
    controls = [
        expect_rejection('wrong binary', lambda: verify_digest(compiler, sha(binary), 'binary'), 'digest mismatch'),
        expect_rejection('wrong source map', lambda: read_path(exports[0], wrong_coordinates, SUPPRESSION), 'one instantiated'),
        expect_rejection('merged cases', lambda: read_path(merged, coords[SUPPRESSION], SUPPRESSION), 'invocation count differs'),
        expect_rejection('missing branch mistaken for skip', lambda: read_path(missing, coords[SUPPRESSION], SUPPRESSION), 'branch mapping'),
        expect_rejection('failed application test', lambda: observed_dispatch(failed_log, 'catch-all/remote', expected['catch-all/remote']), 'no passing'),
        expect_rejection('cross-build pair', lambda: pair(observations[0], wrong_build, 2), 'different builds'),
    ]
    if len(all_pairs(observations[1:])) != 3 or pair(observations[4], observations[7], 0) is not None:
        raise ValueError('collector credited an absent case or two changed inputs')
    return controls + ['remove authority case', 'change two rule inputs']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay', type=Path, help='rebuild observations from a retained run')
    args = parser.parse_args()
    replay(args.replay.resolve() if args.replay else capture())
