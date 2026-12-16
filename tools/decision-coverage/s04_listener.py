#!/usr/bin/env python3
"""Measure IPv6 address and scope comparisons in the Advanced Blocking selector."""

import argparse
import json
import os
from pathlib import Path
import tempfile

from s03_recursion import BRANCH_VALUES, FLAGS, ROOT, TOOLCHAIN, environment, expect_rejection, run, sha, verify_digest


SOURCE = ROOT / 'crates/tdns-policy/src/selector.rs'
TEST = ROOT / 'crates/tdns-policy/tests/selector.rs'
INPUT = ROOT / 'evidence/s04/advanced-select-ipv6-inputs.json'
REFERENCE = ROOT / 'evidence/s04/advanced-select-ipv6-reference.json'
TEST_NAME = 'observe_scoped_ipv6_listener'
CONDITIONS = ('expected.port() != 0', 'expected.port() != actual.port()',
              'expected.ip() == actual.ip() &&', 'expected.scope_id() == actual.scope_id()')
PATHS = ('TFTT', 'TFF-', 'TFTF', 'TT--')


def input_digests():
    paths = (SOURCE, TEST, INPUT, REFERENCE, ROOT / 'Cargo.lock', Path(__file__).resolve(),
             ROOT / 'tools/decision-coverage/s03_recursion.py')
    return {str(path.relative_to(ROOT)): sha(path) for path in paths}


def capture(cases):
    output = Path(tempfile.mkdtemp(prefix='s04-listener.', dir=ROOT / '.reference'))
    print(f'Listener decision run directory {output}', flush=True)
    inputs = input_digests()
    identity, _, _ = environment()
    args = ('test', '--locked', '--offline', '-p', 'tdns-policy', '--test', 'selector')
    msrv = output / 'msrv.stdout'
    msrv.write_text(run('cargo', '+1.99.1', *args))
    env = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(output / 'target'),
               LLVM_PROFILE_FILE=str(output / 'build-%m-%p.profraw'))
    build = run('cargo', f'+{TOOLCHAIN}', *args, '--no-run', '--message-format=json', env=env)
    (output / 'build.jsonl').write_text(build)
    binary, = [Path(row['executable']) for row in map(json.loads, build.splitlines())
               if row.get('executable') and row['target']['name'] == 'selector']
    artifacts = {}
    for case in cases:
        profile, stdout = (output / f'{case}.{ext}' for ext in ('profraw', 'stdout'))
        stdout.write_text(run(binary, '--ignored', '--exact', TEST_NAME, '--nocapture', env=dict(
            env, LLVM_PROFILE_FILE=str(profile), TDNS_LISTENER_DECISION_CASE=case)))
        artifacts[case] = {'profile': sha(profile), 'stdout': sha(stdout)}
    if input_digests() != inputs:
        raise ValueError('listener source or evidence changed during capture')
    record = {'commit': run('git', 'rev-parse', 'HEAD').strip(), 'build': identity, 'inputs': inputs,
              'binary': str(binary.relative_to(output)), 'binary_sha256': sha(binary),
              'msrv_sha256': sha(msrv), 'artifacts': artifacts}
    (output / 'build-record.json').write_text(json.dumps(record, indent=2) + '\n')
    return output


def coordinates():
    lines = SOURCE.read_text().splitlines()
    result = []
    for expression in CONDITIONS:
        location, = [(line, source.index(expression) + 1)
                     for line, source in enumerate(lines, 1) if expression in source]
        result.append(location)
    return result


def observe(log, expected):
    if f'test {TEST_NAME} ... ok' not in log.splitlines() or '1 passed; 0 failed' not in log:
        raise ValueError('no passing application observation')
    rows = [json.loads(line.removeprefix('listener-decision '))
            for line in log.splitlines() if line.startswith('listener-decision ')]
    if rows != [expected]:
        raise ValueError('listener inputs or group differ from the pinned observation')
    return rows[0]


def profile_branches(llvm, binary, target, locations, *profiles):
    run(llvm / 'llvm-profdata', 'merge', *profiles, '-o', target)
    report = json.loads(run(llvm / 'llvm-cov', 'export', binary, f'-instr-profile={target}', SOURCE))
    functions = [function for dataset in report['data'] for function in dataset['functions']
                 if function['count'] and 'socket_matches' in function['name']]
    if len(functions) != 1 or functions[0]['count'] != 1:
        raise ValueError('expected one socket comparison invocation')
    function = functions[0]
    branches = [branch for branch in function['branches'] if tuple(branch[:2]) in locations
                and Path(function['filenames'][branch[6]]) == SOURCE]
    if len(branches) != len(locations) or {tuple(b[:2]) for b in branches} != set(locations):
        raise ValueError('ambiguous socket comparison branch mapping')
    by_location = {tuple(b[:2]): tuple(b[4:6]) for b in branches}
    counts = [by_location[location] for location in locations]
    if any(count not in BRANCH_VALUES for count in counts):
        raise ValueError('socket condition evaluated more than once')
    return function['name'], counts, ''.join(BRANCH_VALUES[count] for count in counts)


def listener_parts(endpoint):
    address, port = endpoint.removeprefix('[').split(']:')
    ip, scope = address.rsplit('%', 1)
    return {'address': ip, 'scope': int(scope), 'port': int(port)}


def independence(match, mismatch, target):
    index = {'address': 2, 'scope': 3}[target]
    if (match['occurrence'], match['binary_sha256']) != (mismatch['occurrence'], mismatch['binary_sha256']):
        raise ValueError('different compiled occurrences')
    if (match['evaluation'] == mismatch['evaluation'] or match['case'] == mismatch['case']
            or match['path'] != 'TFTT' or mismatch['path'][index] != 'F'
            or mismatch['path'][:2] != 'TF' or match['outcome'] == mismatch['outcome']):
        raise ValueError('no distinct eligible target outcomes')
    first, second = (row['application'] for row in (match, mismatch))
    left = listener_parts(first['listener'])
    right = listener_parts(second['listener'])
    if (first['configured'] != second['configured'] or first['client'] != second['client']
            or first['snapshot'] != second['snapshot'] or left.pop(target) == right.pop(target) or left != right):
        raise ValueError('more than the target stimulus changed')
    return {'condition': target, 'cases': [match['case'], mismatch['case']],
            'fixed_listener_inputs': left, 'rule': 'unique-cause-compatible/ipv6-listener-v1',
            'non_target_proof': ('scope comparison is pure and both scope IDs stayed fixed' if target == 'address'
                                 else 'address comparison evaluated true in both invocations')}


def replay(output, inputs, reference):
    record = json.loads((output / 'build-record.json').read_text())
    identity, llvm, compiler = environment()
    if record['build'] != identity or record['inputs'] != input_digests():
        raise ValueError('listener compiler or evidence inputs differ')
    binary = output / record['binary']
    verify_digest(binary, record['binary_sha256'], 'binary')
    verify_digest(output / 'msrv.stdout', record['msrv_sha256'], 'MSRV verdict')
    if sha(INPUT) != reference['input_sha256']:
        raise ValueError('reference belongs to other stimulus inputs')
    captured = Path(tempfile.mkdtemp(prefix='replay.', dir=output))
    locations = coordinates()
    listener, = inputs['listener_rules']
    observations, logs, profiles, expected = [], [], [], []
    for case, row, expected_path in zip(inputs['queries'], reference['selections'], PATHS, strict=True):
        name = case['id']
        snapshot, = inputs['snapshots']
        if (row['id'], row['snapshot']) != (name, snapshot):
            raise ValueError('reference selector case IDs differ')
        witness = {'case': name, 'snapshot': snapshot, 'group': row['group'], 'client': case['client'],
                   'configured': '[{address}]:{port}'.format(**listener), 'listener': '[{ip}]:{port}'.format(**case)}
        profile, stdout = (output / f'{name}.{ext}' for ext in ('profraw', 'stdout'))
        verify_digest(profile, record['artifacts'][name]['profile'], name)
        verify_digest(stdout, record['artifacts'][name]['stdout'], name)
        log = stdout.read_text()
        application = observe(log, witness)
        occurrence, counts, path = profile_branches(llvm, binary, captured / f'{name}.profdata', locations, profile)
        outcome = path == 'TFTT'
        if path != expected_path or outcome != (application['group'] == listener['group']):
            raise ValueError('compiled path and selected-group verdict disagree')
        observations.append({'case': name, 'application': application, 'occurrence': occurrence,
                             'binary_sha256': record['binary_sha256'], 'evaluation': sha(profile),
                             'branch_counts_true_false': counts, 'path': path, 'outcome': outcome})
        profiles.append(profile)
        logs.append(log)
        expected.append(witness)
    if len({item['evaluation'] for item in observations}) != len(PATHS):
        raise ValueError('listener cases require independent profiles')
    match, address, scope, port = observations
    pairs = [independence(match, address, 'address'), independence(match, scope, 'scope')]
    conflicting_inputs = dict(address, application=dict(address['application'], listener='[fe80::54%8]:53'))
    reused_profile = dict(address, evaluation=match['evaluation'])
    controls = [
        expect_rejection('wrong binary', lambda: verify_digest(compiler, sha(binary), 'binary'), 'digest mismatch'),
        expect_rejection('merged invocations', lambda: profile_branches(
            llvm, binary, captured / 'merged.profdata', locations, *profiles[:2]), 'one socket comparison invocation'),
        expect_rejection('wrong application observation', lambda: observe(logs[1], expected[2]), 'pinned observation'),
        expect_rejection('both operands changed', lambda: independence(match, conflicting_inputs, 'address'),
                         'more than the target stimulus changed'),
        expect_rejection('reused profile', lambda: independence(match, reused_profile, 'address'), 'eligible target'),
        expect_rejection('port rejected before target', lambda: independence(match, port, 'scope'), 'eligible target'),
    ]
    result = captured / 'observations.json'
    report = {'commit': record['commit'], 'build': identity, 'inputs': record['inputs'],
              'decision': 'S04-LISTENER.ipv6_address_and_scope', 'source': str(SOURCE.relative_to(ROOT)),
              'conditions': dict(zip(CONDITIONS, locations, strict=True)), 'observations': observations,
              'pairs': pairs, 'controls_rejected': controls,
              'scope': 'Only address and scope comparison in the IPv6 arm. The port check is a control.'}
    result.write_text(json.dumps(report, indent=2) + '\n')
    print(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    inputs = json.loads(INPUT.read_text())
    reference = json.loads(REFERENCE.read_text())
    (ROOT / '.reference').mkdir(exist_ok=True)
    output = args.replay or capture([case['id'] for case in inputs['queries']])
    replay(output, inputs, reference)


if __name__ == '__main__':
    main()
