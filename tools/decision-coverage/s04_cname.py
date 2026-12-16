#!/usr/bin/env python3
"""Measure the compiled CNAME policy guard with isolated synthetic resolver replies."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile

from s03_recursion import BRANCH_VALUES, FLAGS, ROOT, TOOLCHAIN, environment, expect_rejection, run, sha, verify_digest


SOURCE = ROOT / 'crates/tdns-engine/src/lib.rs'
TEST = ROOT / 'crates/tdns-engine/tests/cname_policy.rs'
WIRE = ROOT / 'crates/tdns-wire/src/datagram.rs'
INPUT = ROOT / 'evidence/s04/cname-inputs.json'
REFERENCE = ROOT / 'evidence/s04/cname-reference.json'
TEST_NAME = 'observe_cname_guard'
DECISION = 'S04-ALLOW.cname_rewrite'
CONDITIONS = ('check_cnames', 'resolved.is_answer_to(query)', '!resolved.is_signed()')
CASES = tuple(f'S04-ALLOW-{number:03}' for number in range(1, 5))
PATHS = ('TTT', 'F--', 'TF-', 'TTF')


def input_digests():
    paths = (SOURCE, TEST, WIRE, INPUT, REFERENCE, ROOT / 'Cargo.lock', Path(__file__).resolve(),
             ROOT / 'tools/decision-coverage/s03_recursion.py')
    return {str(path.relative_to(ROOT)): sha(path) for path in paths}


def capture():
    (ROOT / '.reference').mkdir(exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix='s04-cname.', dir=ROOT / '.reference'))
    print(f'CNAME decision run directory {output}', flush=True)
    inputs = input_digests()
    identity, _, _ = environment()
    args = ('test', '--locked', '--offline', '-p', 'tdns-engine', '--test', 'cname_policy')
    msrv = output / 'msrv.stdout'
    msrv.write_text(run('cargo', '+1.99.1', *args))
    env = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(output / 'target'),
               LLVM_PROFILE_FILE=str(output / 'build-%m-%p.profraw'))
    build = run('cargo', f'+{TOOLCHAIN}', *args, '--no-run', '--message-format=json', env=env)
    (output / 'build.jsonl').write_text(build)
    binary, = [Path(row['executable']) for row in map(json.loads, build.splitlines())
               if row.get('executable') and row['target']['name'] == 'cname_policy']
    artifacts = {}
    for case in CASES:
        profile, stdout = (output / f'{case}.{ext}' for ext in ('profraw', 'stdout'))
        stdout.write_text(run(binary, '--ignored', '--exact', TEST_NAME, '--nocapture', env=dict(
            env, LLVM_PROFILE_FILE=str(profile), TDNS_CNAME_DECISION_CASE=case)))
        artifacts[case] = {'profile': sha(profile), 'stdout': sha(stdout)}
    if input_digests() != inputs:
        raise ValueError('CNAME source or evidence changed during capture')
    record = {'commit': run('git', 'rev-parse', 'HEAD').strip(), 'build': identity, 'inputs': inputs,
              'binary': str(binary.relative_to(output)), 'binary_sha256': sha(binary),
              'msrv_sha256': sha(msrv), 'artifacts': artifacts}
    (output / 'build-record.json').write_text(json.dumps(record, indent=2) + '\n')
    return output


def coordinates():
    (number, line), = [(number, line) for number, line in enumerate(SOURCE.read_text().splitlines(), 1)
                       if all(condition in line for condition in CONDITIONS)]
    return [(number, line.index(condition) + 1) for condition in CONDITIONS]


def profile_branches(llvm, binary, target, locations, *profiles):
    run(llvm / 'llvm-profdata', 'merge', *profiles, '-o', target)
    report = json.loads(run(llvm / 'llvm-cov', 'export', binary, f'-instr-profile={target}', SOURCE))
    located = []
    for dataset in report['data']:
        for function in dataset['functions']:
            branches = [branch for branch in function['branches'] if tuple(branch[:2]) in locations
                        and Path(function['filenames'][branch[6]]) == SOURCE]
            if function['count'] and branches:
                located.append((function, branches))
    if len(located) != 1 or located[0][0]['count'] != 1:
        raise ValueError('expected one CNAME policy invocation')
    function, branches = located[0]
    by_location = {tuple(b[:2]): tuple(b[4:6]) for b in branches}
    if len(branches) != len(locations) or set(by_location) != set(locations):
        raise ValueError('ambiguous CNAME guard branch mapping')
    counts = [by_location[location] for location in locations]
    if any(count not in BRANCH_VALUES for count in counts):
        raise ValueError('CNAME condition evaluated more than once')
    return function['name'], counts, ''.join(BRANCH_VALUES[count] for count in counts)


def observe(log, case, query_id, chain):
    if f'test {TEST_NAME} ... ok' not in log.splitlines() or '1 passed; 0 failed' not in log:
        raise ValueError('no passing application observation')
    rows = [json.loads(line.removeprefix('cname-decision '))
            for line in log.splitlines() if line.startswith('cname-decision ')]
    if len(rows) != 1:
        raise ValueError('expected one CNAME application observation')
    row = rows[0]
    packet = bytes(row.pop('upstream_wire'))
    rewrite, allow, uncorrelated, tsig = (case == item for item in CASES)
    supplied = {'id': query_id + int(uncorrelated), 'code': 0, 'correlated': not uncorrelated,
                'signed': tsig, 'targets': [name + '.' for name in chain[1:]]}
    expected = {'case': case, 'query_id': query_id, 'allowed': chain[0] if allow else None,
                'supplied': supplied, 'routed': {**supplied, 'code': 3 if rewrite else 0},
                'client_response': rewrite or allow, 'resolver_calls': 1}
    if row != expected or struct.unpack_from('!H', packet)[0] != supplied['id']:
        raise ValueError('CNAME application observation disagrees with the case')
    return row, packet


def check_stimuli(wires):
    base, allowed, different_id, tsig = wires
    if allowed != base or different_id[2:] != base[2:]:
        raise ValueError('a non-target resolver input changed')
    base_records = struct.unpack_from('!H', base, 10)[0]
    if (tsig[:10] != base[:10] or tsig[12:len(base)] != base[12:]
            or struct.unpack_from('!H', tsig, 10)[0] != base_records + 1):
        raise ValueError('TSIG changed existing reply bytes')
    owner = b'\x0bfixture-key\x07example\0'
    record = tsig[len(base):]
    if not record.startswith(owner) or len(record) < len(owner) + 10:
        raise ValueError('missing TSIG fixture record')
    kind, dns_class, ttl, length = struct.unpack_from('!HHIH', record, len(owner))
    if (kind, dns_class, ttl, length) != (250, 255, 0, len(record) - len(owner) - 10):
        raise ValueError('invalid TSIG fixture record')


def replay(output):
    record = json.loads((output / 'build-record.json').read_text())
    identity, llvm, compiler = environment()
    if record['build'] != identity or record['inputs'] != input_digests():
        raise ValueError('CNAME compiler or evidence inputs differ')
    binary = output / record['binary']
    verify_digest(binary, record['binary_sha256'], 'binary')
    verify_digest(output / 'msrv.stdout', record['msrv_sha256'], 'MSRV verdict')
    inputs, reference = (json.loads(path.read_text()) for path in (INPUT, REFERENCE))
    if reference['input_sha256'] != sha(INPUT):
        raise ValueError('reference belongs to other stimulus inputs')
    blocked, = [row for row in reference['packets'] if row['test'] == 'blocked-target']
    directory = Path(tempfile.mkdtemp(prefix='replay.', dir=output))
    locations = coordinates()
    observations, wires, profiles, logs = [], [], [], []
    for case, expected_path in zip(CASES, PATHS, strict=True):
        profile, stdout = (output / f'{case}.{ext}' for ext in ('profraw', 'stdout'))
        verify_digest(profile, record['artifacts'][case]['profile'], case)
        verify_digest(stdout, record['artifacts'][case]['stdout'], case)
        log = stdout.read_text()
        witness, wire = observe(log, case, blocked['id'], inputs['chain'])
        occurrence, counts, path = profile_branches(llvm, binary, directory / f'{case}.profdata', locations, profile)
        if path != expected_path or (path == 'TTT') != (witness['routed']['code'] == 3):
            raise ValueError('compiled path and rewrite verdict disagree')
        observations.append({'case': case, 'application': witness, 'occurrence': occurrence,
                             'evaluation': sha(profile), 'resolver_wire_sha256': hashlib.sha256(wire).hexdigest(),
                             'branch_counts_true_false': counts, 'path': path, 'outcome': path == 'TTT'})
        wires.append(wire)
        profiles.append(profile)
        logs.append(log)
    if len({item['occurrence'] for item in observations}) != 1:
        raise ValueError('CNAME cases used different compiled occurrences')
    if len({item['evaluation'] for item in observations}) != len(CASES):
        raise ValueError('CNAME cases require independent profiles')
    check_stimuli(wires)
    proof = ('Both cases received the same correlated unsigned reply bytes. Only the original-name allowance changed.',
             'Only the DNS ID changed. The resolver reply remained unsigned.',
             'Only an extra TSIG record changed the reply. Both prior conditions evaluated true.')
    pairs = [{'condition': expression, 'cases': [CASES[0], case], 'non_target_proof': why,
              'rule': 'unique-cause-compatible/cname-rewrite-v1', 'verdict': 'eligible'}
             for expression, case, why in zip(CONDITIONS, CASES[1:], proof, strict=True)]
    controls = [
        expect_rejection('wrong binary', lambda: verify_digest(compiler, sha(binary), 'binary'), 'digest mismatch'),
        expect_rejection('merged invocations', lambda: profile_branches(
            llvm, binary, directory / 'merged.profdata', locations, *profiles[:2]), 'one CNAME policy invocation'),
        expect_rejection('wrong application case', lambda: observe(
            logs[2], CASES[3], blocked['id'], inputs['chain']), 'observation disagrees'),
        expect_rejection('signature and ID both changed', lambda: check_stimuli(
            [*wires[:3], wires[2][:2] + wires[3][2:]]), 'changed existing reply bytes'),
    ]
    result = directory / 'observations.json'
    report = {'commit': record['commit'], 'build': identity, 'inputs': record['inputs'], 'decision': DECISION,
              'binary_sha256': record['binary_sha256'], 'source': str(SOURCE.relative_to(ROOT)),
              'conditions': dict(zip(CONDITIONS, locations, strict=True)), 'observations': observations,
              'pairs': pairs, 'controls_rejected': controls,
              'scope': 'Only the dispatcher rewrite guard in this build. The TSIG stimulus is not authenticated.'}
    result.write_text(json.dumps(report, indent=2) + '\n')
    print(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    replay(args.replay or capture())


if __name__ == '__main__':
    main()
