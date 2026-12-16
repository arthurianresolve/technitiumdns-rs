#!/usr/bin/env python3
"""Measure the Core and Advanced Blocking TXT report decisions."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile

from s03_recursion import BRANCH_VALUES, FLAGS, ROOT, TOOLCHAIN, environment, expect_rejection, run, sha, verify_digest


SOURCE = ROOT / 'crates/tdns-wire/src/datagram/policy.rs'
TEST = ROOT / 'crates/tdns-wire/tests/blocking_report.rs'
EVIDENCE = ROOT / 'evidence/s04'
TEST_NAME = 'observe_blocking_report'
BACKENDS = {
    'core': ('record_type == RecordType::TXT', 'Some(reports) = reports'),
    'advanced': ('kind == RecordType::TXT', 'Some(report) = &report'),
}
EDNS_GATE = '(Some(edns), Some(reports))'


def input_paths():
    return [(backend, EVIDENCE / f'{backend}-report-mode-inputs.json',
             EVIDENCE / f'{backend}-report-mode-reference.json') for backend in BACKENDS]


def input_digests():
    paths = [SOURCE, TEST, ROOT / 'Cargo.lock', Path(__file__).resolve(),
             ROOT / 'tools/decision-coverage/s03_recursion.py']
    paths.extend(path for _, *pair in input_paths() for path in pair)
    return {str(path.relative_to(ROOT)): sha(path) for path in paths}


def cases():
    for backend, input_path, reference_path in input_paths():
        inputs, reference = (json.loads(path.read_text()) for path in (input_path, reference_path))
        if sha(input_path) != reference['input_sha256']:
            raise ValueError('report reference belongs to other inputs')
        rows = reference['reports'] if backend == 'core' else reference['packets']
        for query, row in zip(inputs['queries'], rows, strict=True):
            packet = row.get('packet', row)
            if packet['id'] != query['id']:
                raise ValueError('report reference case IDs differ')
            report_count = (len(inputs['sources']) if backend == 'core' else 1) if query['reporting'] else 0
            yield backend, query, packet, report_count


def capture():
    (ROOT / '.reference').mkdir(exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix='s04-report.', dir=ROOT / '.reference'))
    print(f'Report decision run directory {output}', flush=True)
    inputs = input_digests()
    identity, _, _ = environment()
    args = ('test', '--locked', '--offline', '-p', 'tdns-wire', '--test', 'blocking_report')
    msrv = output / 'msrv.stdout'
    msrv.write_text(run('cargo', '+1.99.1', *args))
    env = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(output / 'target'),
               LLVM_PROFILE_FILE=str(output / 'build-%m-%p.profraw'))
    build = run('cargo', f'+{TOOLCHAIN}', *args, '--no-run', '--message-format=json', env=env)
    (output / 'build.jsonl').write_text(build)
    binary, = [Path(row['executable']) for row in map(json.loads, build.splitlines())
               if row.get('executable') and row['target']['name'] == 'blocking_report']
    artifacts = {}
    for _, query, _, _ in cases():
        case = str(query['id'])
        profile, stdout = (output / f'{case}.{ext}' for ext in ('profraw', 'stdout'))
        stdout.write_text(run(binary, '--ignored', '--exact', TEST_NAME, '--nocapture', env=dict(
            env, LLVM_PROFILE_FILE=str(profile), TDNS_REPORT_DECISION_CASE=case)))
        artifacts[case] = {'profile': sha(profile), 'stdout': sha(stdout)}
    if input_digests() != inputs:
        raise ValueError('report source or evidence changed during capture')
    record = {'commit': run('git', 'rev-parse', 'HEAD').strip(), 'build': identity, 'inputs': inputs,
              'binary': str(binary.relative_to(output)), 'binary_sha256': sha(binary),
              'msrv_sha256': sha(msrv), 'artifacts': artifacts}
    (output / 'build-record.json').write_text(json.dumps(record, indent=2) + '\n')
    return output


def coordinates(expressions):
    lines = SOURCE.read_text().splitlines()
    result = []
    for expression in expressions:
        location, = [(number, line.index(expression) + 1) for number, line in enumerate(lines, 1)
                     if expression in line]
        result.append(location)
    return result


def profile_branches(llvm, binary, target, *profiles):
    run(llvm / 'llvm-profdata', 'merge', *profiles, '-o', target)
    return json.loads(run(llvm / 'llvm-cov', 'export', binary, f'-instr-profile={target}', SOURCE))


def observe_path(report, locations, expected_calls):
    matches = []
    for dataset in report['data']:
        for function in dataset['functions']:
            branches = [branch for branch in function['branches'] if tuple(branch[:2]) in locations
                        and Path(function['filenames'][branch[6]]) == SOURCE]
            if branches:
                matches.append((function, branches))
    if len(matches) != 1 or matches[0][0]['count'] != expected_calls:
        raise ValueError('report formatter invocation count differs')
    function, branches = matches[0]
    by_location = {tuple(b[:2]): tuple(b[4:6]) for b in branches}
    if len(branches) != len(locations) or set(by_location) != set(locations):
        raise ValueError('ambiguous formatter branch mapping')
    counts = [by_location[location] for location in locations]
    if any(count not in BRANCH_VALUES for count in counts):
        raise ValueError('report condition evaluated more than once')
    path = ''.join(BRANCH_VALUES[count] for count in counts) if expected_calls else None
    return {'occurrence': function['name'], 'invocations': expected_calls,
            'branch_counts_true_false': counts, 'path': path}


def observe(log, packet, count):
    if f'test {TEST_NAME} ... ok' not in log.splitlines() or '1 passed; 0 failed' not in log:
        raise ValueError('no passing application observation')
    rows = [json.loads(line.removeprefix('report-decision '))
            for line in log.splitlines() if line.startswith('report-decision ')]
    if len(rows) != 1:
        raise ValueError('expected one report application observation')
    row = rows[0]
    request, response = (bytes(row[field]) for field in ('query', 'response'))
    expected = bytes.fromhex(packet.get('udp_hex', packet.get('response_hex')))
    if (row['id'] != packet['id'] or request.hex() != packet['query_hex'] or row['report_count'] != count
            or response[:12] != expected[:12]):
        raise ValueError('report application observation disagrees with the reference')
    return {'report_count': count, 'response_header': struct.unpack_from('!6H', response),
            'response_sha256': hashlib.sha256(response).hexdigest()}


def independence(positive, negative, target):
    if positive['backend'] != negative['backend'] or positive['txt_guard']['occurrence'] != negative['txt_guard']['occurrence']:
        raise ValueError('different compiled report guards')
    if (positive['evaluation'] == negative['evaluation'] or positive['txt_guard']['path'] != 'TT'
            or negative['txt_guard']['path'] != ('F-' if target == 'type' else 'TF')):
        raise ValueError('no independent report guard outcomes')
    left, right = (dict(row['stimulus']) for row in (positive, negative))
    if left.pop(target) == right.pop(target) or left != right:
        raise ValueError('a non-target report input changed')
    return {'backend': positive['backend'], 'target': target, 'cases': [positive['id'], negative['id']],
            'fixed_inputs': left, 'rule': 'unique-cause-compatible/report-txt-v1',
            'non_target_proof': ('The same report argument came from the fixed enabled configuration.' if target == 'type'
                                 else 'Both questions reached the TXT branch with the same type.')}


def replay(output):
    record = json.loads((output / 'build-record.json').read_text())
    identity, llvm, compiler = environment()
    if record['build'] != identity or record['inputs'] != input_digests():
        raise ValueError('report compiler or evidence inputs differ')
    binary = output / record['binary']
    verify_digest(binary, record['binary_sha256'], 'binary')
    verify_digest(output / 'msrv.stdout', record['msrv_sha256'], 'MSRV verdict')
    directory = Path(tempfile.mkdtemp(prefix='replay.', dir=output))
    locations = {backend: coordinates(expressions) for backend, expressions in BACKENDS.items()}
    ede_location = coordinates((EDNS_GATE,))
    observations, logs, profiles, packets = [], [], [], []
    for backend, query, packet, count in cases():
        case = str(query['id'])
        profile, stdout = (output / f'{case}.{ext}' for ext in ('profraw', 'stdout'))
        for file, label in ((profile, 'profile'), (stdout, 'stdout')):
            verify_digest(file, record['artifacts'][case][label], case)
        log = stdout.read_text()
        application = observe(log, packet, count)
        data = profile_branches(llvm, binary, directory / f'{case}.profdata', profile)
        txt = query['type'] == 'TXT'
        reporting = query['reporting']
        took_txt = txt and reporting
        txt_guard = observe_path(data, locations[backend], 1)
        ede_gate = observe_path(data, ede_location, int(not took_txt))
        if (txt_guard['path'] != ('TT' if took_txt else 'TF' if txt else 'F-')
                or ede_gate['path'] != (None if took_txt else 'T' if query['edns'] and reporting else 'F')):
            raise ValueError(f'compiled report paths differ for {case}')
        stimulus = {key: query[key] for key in ('name', 'type', 'edns', 'reporting')}
        observations.append({'id': query['id'], 'backend': backend, 'stimulus': stimulus,
                             'application': application, 'evaluation': sha(profile),
                             'txt_guard': txt_guard, 'ede_gate': ede_gate})
        logs.append(log)
        profiles.append(profile)
        packets.append(packet)
    if len({row['evaluation'] for row in observations}) != len(observations):
        raise ValueError('report cases require distinct profile artifacts')
    indexed = {row['id']: row for row in observations}
    pairs = [independence(indexed[first], indexed[second], target)
             for first, second, target in ((721, 723, 'type'), (721, 725, 'reporting'),
                                           (621, 623, 'type'), (621, 625, 'reporting'))]
    merged = profile_branches(llvm, binary, directory / 'merged.profdata', *profiles[:2])
    controls = [
        expect_rejection('wrong binary', lambda: verify_digest(compiler, sha(binary), 'binary'), 'digest mismatch'),
        expect_rejection('merged invocations', lambda: observe_path(merged, locations['core'], 1), 'invocation count differs'),
        expect_rejection('wrong application case', lambda: observe(logs[0], packets[1], 2), 'observation disagrees'),
        expect_rejection('type and EDNS both changed', lambda: independence(indexed[721], indexed[724], 'type'), 'non-target'),
    ]
    result = directory / 'observations.json'
    summary = {'commit': record['commit'], 'build': identity, 'inputs': record['inputs'],
               'binary_sha256': record['binary_sha256'], 'source': str(SOURCE.relative_to(ROOT)),
               'txt_conditions': {backend: dict(zip(BACKENDS[backend], points, strict=True)) for backend, points in locations.items()},
               'ede_condition': {EDNS_GATE: ede_location[0]}, 'observations': observations, 'pairs': pairs,
               'controls_rejected': controls, 'scope': 'Only TXT report guards receive independence credit. LLVM maps the EDNS/report tuple as one branch.'}
    result.write_text(json.dumps(summary, indent=2) + '\n')
    print(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    replay(args.replay or capture())


if __name__ == '__main__':
    main()
