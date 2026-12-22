#!/usr/bin/env python3
"""Reconcile S03 candidate coordinates with pinned tdnsd symbols and raw profiles."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
CANDIDATES = ROOT / 'evidence/s03/release-scope-candidates-a7dd593.json'
RELEASE = ROOT / 'evidence/s03/release-instrumentation-a7dd593.json'
UDP = ROOT / 'evidence/s03/udp-destination-daemon-pairs-804d233.json'
RECURSION = ROOT / 'evidence/s03/daemon-recursion-pair-e3ab05b.json'
BINARY = ROOT / '.reference/s03-nightly-release.zwVtaX/target/release/tdnsd'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command):
    return subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True).stdout


def targets(candidate_map):
    selected = {}
    for scope, row in candidate_map['scopes'].items():
        for site in row['sites']:
            key = (site['path'], site['line'], site['column'])
            if key not in selected:
                selected[key] = {'source_line': site['source_line'],
                                 'branch_records': site['branch_records'], 'scopes': []}
            else:
                if (selected[key]['source_line'] != site['source_line']
                        or selected[key]['branch_records'] != site['branch_records']):
                    raise ValueError(f'conflicting candidate location: {key}')
            selected[key]['scopes'].append(scope)
    if len(selected) != candidate_map['unique_selected_source_locations']:
        raise ValueError('candidate source location total differs')
    return selected


def input_profiles(udp_run, recursion_run):
    result = []
    for name, evidence, directory, variants in (
            ('udp', json.loads(UDP.read_text()), udp_run, ('wildcard', 'concrete')),
            ('recursion', json.loads(RECURSION.read_text()), recursion_run,
             ('rd_on', 'rd_off', 'allowed', 'denied'))):
        for repetition, trial in enumerate(evidence['repetitions'], 1):
            if len(trial) != len(variants):
                raise ValueError(f'{name}: trial size differs')
            for variant, row in zip(variants, trial, strict=True):
                raw = directory / f'{variant}-{repetition}.profraw'
                if sha(raw) != row['profile_sha256']:
                    raise ValueError(f'{name}:{variant}-{repetition}: raw profile differs')
                result.append((f'{name}:{variant}-{repetition}', raw, row['profile_sha256']))
    return result


def export_profile(binary, raw, selected, llvm, scratch):
    profile = scratch / f'{raw.stem}.profdata'
    run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
    paths = sorted({str(ROOT / key[0]) for key in selected})
    export = subprocess.check_output(
        [llvm / 'llvm-cov', 'export', binary, f'-instr-profile={profile}', *paths], cwd=ROOT)
    report = json.loads(export)['data'][0]
    mapped_files = {str(Path(row['filename']).resolve()) for row in report['files']}
    if mapped_files != set(paths):
        raise ValueError('selected release files differ')
    file_counts = {key: 0 for key in selected}
    for file in report['files']:
        path = str(Path(file['filename']).resolve().relative_to(ROOT))
        for branch in file['branches']:
            key = (path, branch[0], branch[1])
            if key in file_counts:
                file_counts[key] += 1
    for key, count in file_counts.items():
        if count != selected[key]['branch_records']:
            raise ValueError(f'{key}: release file branch map differs')
    found = {key: [] for key in selected}
    for function in report['functions']:
        for index, branch in enumerate(function['branches']):
            path = Path(function['filenames'][branch[6]]).resolve()
            if not path.is_relative_to(ROOT):
                continue
            key = (str(path.relative_to(ROOT)), branch[0], branch[1])
            if key in found:
                found[key].append({
                    'compiled_occurrence': function['name'], 'branch_index': index,
                    'end_line': branch[2], 'end_column': branch[3],
                    'true_count': branch[4], 'false_count': branch[5],
                    'function_count': function['count'],
                })
    for key, rows in found.items():
        rows.sort(key=lambda row: (row['compiled_occurrence'], row['branch_index']))
    return found


def collect(udp_run, recursion_run):
    candidate_map = json.loads(CANDIDATES.read_text())
    release = json.loads(RELEASE.read_text())
    selected = targets(candidate_map)
    if (sha(BINARY) != release['nightly_condition_mapper']['binary_sha256']
            or candidate_map['binary_sha256'] != sha(BINARY)
            or run('git', 'rev-parse', 'HEAD:crates').strip() != release['crate_tree']):
        raise ValueError('release binary or runtime crate tree differs')
    for path, digest in candidate_map['source_sha256'].items():
        if sha(ROOT / path) != digest:
            raise ValueError(f'release source differs: {path}')
    sysroot = Path(run('rustc', '+nightly-2026-11-09', '--print', 'sysroot').strip())
    llvm = sysroot / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    inputs = input_profiles(udp_run, recursion_run)
    accumulated = {key: [] for key in selected}
    with tempfile.TemporaryDirectory(prefix='s03-occurrences.', dir=ROOT / '.reference') as temporary:
        scratch = Path(temporary)
        for label, raw, _ in inputs:
            mapped = export_profile(BINARY, raw, selected, llvm, scratch)
            for key, rows in mapped.items():
                accumulated[key].append(rows)
    sites = []
    for key, rows_by_profile in sorted(accumulated.items()):
        baseline = [(row['compiled_occurrence'], row['branch_index'],
                     row['end_line'], row['end_column']) for row in rows_by_profile[0]]
        if any([(row['compiled_occurrence'], row['branch_index'],
                 row['end_line'], row['end_column']) for row in rows] != baseline
               for rows in rows_by_profile[1:]):
            raise ValueError(f'{key}: compiled occurrence identity changed')
        occurrences = []
        for index, (symbol, branch_index, end_line, end_column) in enumerate(baseline):
            counts = [[rows[index][field] for field in
                       ('true_count', 'false_count', 'function_count')]
                      for rows in rows_by_profile]
            outcomes = {(true, false) for true, false, _ in counts}
            occurrences.append({
                'compiled_occurrence': symbol, 'branch_index': branch_index,
                'end_line': end_line, 'end_column': end_column, 'counts': counts,
                'complementary_singleton_observed': (1, 0) in outcomes and (0, 1) in outcomes,
            })
        path, line, column = key
        sites.append({'path': path, 'line': line, 'column': column,
                      **selected[key], 'occurrences': occurrences,
                      'function_branch_records': len(occurrences),
                      'mapping_status': ('file/function cardinality matches'
                                         if len(occurrences) == selected[key]['branch_records']
                                         else 'file/function cardinality differs; attribution open'),
                      'source_classification': 'pending source and pattern review'})
    return {'schema': 'technitiumdns-rs.s03-release-occurrences.v1',
            'crate_tree': release['crate_tree'], 'binary_sha256': sha(BINARY),
            'candidate_map_sha256': sha(CANDIDATES),
            'collector_sha256': sha(Path(__file__)),
            'profile_inputs': [{'label': label, 'sha256': digest}
                               for label, _, digest in inputs],
            'sites': sites, 'unique_source_locations': len(sites),
            'file_branch_records': sum(site['branch_records'] for site in sites),
            'compiled_branch_records': sum(len(site['occurrences']) for site in sites),
            'release_denominator': None, 'release_coverage_percent': None,
            'status': 'compiled occurrence reconciliation; source-only and MC/DC review pending'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--udp-run', type=Path, required=True)
    parser.add_argument('--recursion-run', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    result = collect(args.udp_run.resolve(), args.recursion_run.resolve())
    if args.replay:
        if result != json.loads(args.output.read_text()):
            raise ValueError('S03 release occurrence replay differs')
    else:
        args.output.write_text(json.dumps(result, separators=(',', ':')) + '\n')
    print(json.dumps({'locations': result['unique_source_locations'],
                      'compiled_records': result['compiled_branch_records'],
                      'profiles': len(result['profile_inputs']),
                      'complementary_singletons': sum(
                          row['complementary_singleton_observed'] for site in result['sites']
                          for row in site['occurrences'])}))


if __name__ == '__main__':
    main()
