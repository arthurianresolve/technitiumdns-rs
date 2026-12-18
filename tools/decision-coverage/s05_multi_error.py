#!/usr/bin/env python3
"""Collect isolated LLVM branch observations for the S05 multi-peer error guard."""

import argparse
import json
import os
from pathlib import Path
import tempfile

from s03_recursion import BRANCH_VALUES, FLAGS, ROOT, TOOLCHAIN, environment, run, sha, verify_digest


SOURCE = ROOT / 'crates/tdns-resolver/src/lib.rs'
GUARD = 'if !matches!(error, ResolveError::InvalidResponse) || last_error.is_none() {'
DECISION = 'S05-ECS-001.record_multi_error'
PREFIX = 'invalid_response_cache_tests::'
CASES = (
    ('s05_ecs_001_multi_error_invalid_after_operational_failure', 'FF', 'Busy'),
    ('s05_ecs_001_multi_error_operational_after_operational_failure', 'T-', 'TimedOut'),
    ('s05_ecs_001_multi_error_first_invalid_response', 'FT', 'InvalidResponse'),
)


def input_digests():
    paths = (SOURCE, ROOT / 'Cargo.lock', Path(__file__).resolve(),
             ROOT / 'tools/decision-coverage/s03_recursion.py')
    return {str(path.relative_to(ROOT)): sha(path) for path in paths}


def coordinates():
    (line, text), = [(number, text) for number, text in enumerate(SOURCE.read_text().splitlines(), 1)
                     if text.strip() == GUARD]
    return line, (text.index('!matches!') + 1, text.index('last_error.is_none()') + 1)


def capture():
    (ROOT / '.reference').mkdir(exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix='s05-multi-error.', dir=ROOT / '.reference'))
    print(f'S05 multi-error run directory {output}', flush=True)
    inputs = input_digests()
    identity, _, _ = environment()
    msrv = run('cargo', '+1.99.1', 'test', '--locked', '--offline', '-p',
               'tdns-resolver', '--lib', 's05_ecs_001_multi_error_')
    if '3 passed; 0 failed' not in msrv:
        raise ValueError('focused MSRV test verdict missing')
    (output / 'msrv.stdout').write_text(msrv)
    env = dict(os.environ, RUSTFLAGS=FLAGS + ' -C opt-level=0', CARGO_INCREMENTAL='0',
               CARGO_TARGET_DIR=str(output / 'target'),
               LLVM_PROFILE_FILE=str(output / 'build-%m-%p.profraw'))
    build = run('cargo', f'+{TOOLCHAIN}', 'test', '--locked', '--offline', '-p',
                'tdns-resolver', '--lib', '--no-run', '--message-format=json', env=env)
    (output / 'build.jsonl').write_text(build)
    binary, = [Path(row['executable']) for row in map(json.loads, build.splitlines())
               if row.get('reason') == 'compiler-artifact' and row.get('executable')
               and row['target']['name'] == 'tdns_resolver' and row['profile']['test']]
    artifacts = {}
    for name, _, _ in CASES:
        profile, stdout = (output / f'{name}.{extension}' for extension in ('profraw', 'stdout'))
        stdout.write_text(run(binary, '--exact', PREFIX + name, '--nocapture',
                              env=dict(env, LLVM_PROFILE_FILE=str(profile))))
        artifacts[name] = {'profile_sha256': sha(profile), 'stdout_sha256': sha(stdout)}
    if input_digests() != inputs:
        raise ValueError('source or collector changed during capture')
    record = {'commit': run('git', 'rev-parse', 'HEAD').strip(), 'build': identity,
              'flags': env['RUSTFLAGS'], 'inputs': inputs,
              'binary': str(binary.relative_to(output)), 'binary_sha256': sha(binary),
              'msrv_sha256': sha(output / 'msrv.stdout'), 'artifacts': artifacts}
    (output / 'build-record.json').write_text(json.dumps(record, indent=2) + '\n')
    return output


def measure(llvm, binary, profile, merged, line, columns):
    run(llvm / 'llvm-profdata', 'merge', profile, '-o', merged)
    report = json.loads(run(llvm / 'llvm-cov', 'export', binary,
                            f'-instr-profile={merged}', SOURCE))
    located = []
    for dataset in report['data']:
        for function in dataset['functions']:
            if 'record_multi_error' not in function['name']:
                continue
            branches = [branch for branch in function['branches']
                        if branch[0] == line and Path(function['filenames'][branch[6]]) == SOURCE]
            if branches:
                located.append((function, branches))
    if len(located) != 1 or located[0][0]['count'] != 1:
        raise ValueError('expected one attributed multi-error invocation')
    function, branches = located[0]
    if len(branches) != 2 or tuple(branch[1] for branch in branches) != columns:
        raise ValueError('ambiguous multi-error source mapping')
    counts = [tuple(branch[4:6]) for branch in branches]
    if any(count not in BRANCH_VALUES for count in counts):
        raise ValueError('condition evaluated more than once')
    return function['name'], counts, ''.join(BRANCH_VALUES[count] for count in counts), len(function['mcdc_records'])


def replay(output):
    record = json.loads((output / 'build-record.json').read_text())
    identity, llvm, _ = environment()
    if record['build'] != identity or record['inputs'] != input_digests():
        raise ValueError('compiler or evidence inputs differ')
    binary = output / record['binary']
    verify_digest(binary, record['binary_sha256'], 'binary')
    verify_digest(output / 'msrv.stdout', record['msrv_sha256'], 'MSRV verdict')
    line, columns = coordinates()
    merged = Path(tempfile.mkdtemp(prefix='replay.', dir=output))
    observations = []
    for name, expected_path, result in CASES:
        profile, stdout = (output / f'{name}.{extension}' for extension in ('profraw', 'stdout'))
        verify_digest(profile, record['artifacts'][name]['profile_sha256'], name)
        verify_digest(stdout, record['artifacts'][name]['stdout_sha256'], name)
        log = stdout.read_text()
        if f'test {PREFIX + name} ... ok' not in log.splitlines() or '1 passed; 0 failed' not in log:
            raise ValueError(f'{name} has no passing assertion')
        symbol, counts, path, native_records = measure(llvm, binary, profile,
                                                         merged / f'{name}.profdata', line, columns)
        if path != expected_path:
            raise ValueError(f'{name} compiled path differs: {path}')
        observations.append({'case': name, 'asserted_error': result, 'path': path,
                             'branch_counts_true_false': counts, 'function': symbol,
                             'function_invocations': 1, 'native_mcdc_records': native_records,
                             'profile_sha256': sha(profile)})
    if len({item['function'] for item in observations}) != 1 or len({item['profile_sha256'] for item in observations}) != 3:
        raise ValueError('cases did not measure one compiled occurrence in three independent processes')
    report = {
        'case_id': 'S05-ECS-001', 'decision': DECISION, 'commit': record['commit'],
        'build': identity, 'flags': record['flags'], 'inputs': record['inputs'],
        'binary_sha256': record['binary_sha256'], 'msrv_sha256': record['msrv_sha256'],
        'source': str(SOURCE.relative_to(ROOT)), 'line': line, 'condition_columns': columns,
        'conditions': ['!matches!(error, ResolveError::InvalidResponse)', 'last_error.is_none()'],
        'observations': observations,
        'candidate_pairs': [
            {'condition': 1, 'cases': [CASES[0][0], CASES[1][0]],
             'non_target_proof': 'Both tests initialize last_error to Some(Busy); is_none is pure and false, but skipped in T-.'},
            {'condition': 2, 'cases': [CASES[0][0], CASES[2][0]],
             'non_target_proof': 'Both tests supply InvalidResponse, so the first condition evaluates false.'},
        ],
        'native_mcdc_records_total': sum(item['native_mcdc_records'] for item in observations),
        'mcdc_credit': 'none; native records absent and independent review pending',
        'scope': 'Only record_multi_error; integration and other S05 decisions remain open.',
    }
    result = merged / 'observations.json'
    result.write_text(json.dumps(report, indent=2) + '\n')
    print(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    replay(args.replay or capture())


if __name__ == '__main__':
    main()
