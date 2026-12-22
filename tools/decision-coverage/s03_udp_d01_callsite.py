#!/usr/bin/env python3
"""Attribute both Destination::new calls in pinned tdnsd UDP profiles."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
PIN = ROOT / 'evidence/s03/release-instrumentation-a7dd593.json'
UDP = ROOT / 'evidence/s03/udp-destination-daemon-pairs-804d233.json'
BINARY = ROOT / '.reference/s03-nightly-release.zwVtaX/target/release/tdnsd'
INGRESS = ROOT / 'crates/tdns-transport/src/ingress.rs'
DESTINATION = ROOT / 'crates/tdns-transport/src/udp_destination.rs'
CALLS = ((30, 17), (163, 23))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command):
    return subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True).stdout


def extract(raw, scratch, llvm):
    profile = scratch / f'{raw.stem}.profdata'
    run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
    export = run(llvm / 'llvm-cov', 'export', BINARY, f'-instr-profile={profile}',
                 INGRESS, DESTINATION)
    data = json.loads(export)['data'][0]
    ingress_file, = [file for file in data['files']
                     if Path(file['filename']).resolve() == INGRESS]
    calls = []
    for line, column in CALLS:
        segments = [segment for segment in ingress_file['segments']
                    if segment[0] == line and segment[1] == column]
        if len(segments) != 1:
            raise ValueError(f'ingress call site {line}:{column} is ambiguous')
        calls.append({'line': line, 'column': column, 'count': segments[0][2]})
    found = []
    for function in data['functions']:
        if 'Destination3new' not in function['name'] or not function['count']:
            continue
        for branch in function['branches']:
            if ((branch[0], branch[1]) == (18, 12)
                    and Path(function['filenames'][branch[6]]).resolve() == DESTINATION):
                found.append((function, branch))
    if len(found) != 1:
        raise ValueError('active Destination::new occurrence is ambiguous')
    function, branch = found[0]
    return (calls, {'compiled_occurrence': function['name'],
                    'function_count': function['count'],
                    'true_count': branch[4], 'false_count': branch[5]},
            hashlib.sha256(export.encode()).hexdigest())


def collect(directory):
    pin = json.loads(PIN.read_text())
    udp = json.loads(UDP.read_text())
    if (sha(BINARY) != pin['nightly_condition_mapper']['binary_sha256']
            or udp['binary_sha256'] != sha(BINARY)
            or run('git', 'rev-parse', 'HEAD:crates').strip() != pin['crate_tree']):
        raise ValueError('pinned daemon identity differs')
    lines = INGRESS.read_text().splitlines()
    if (sum('Destination::new(' in line for line in lines) != 2
            or 'Destination::new(&udp)?' not in lines[29]
            or 'Destination::new(&socket)?' not in lines[162]):
        raise ValueError('Destination::new call sites changed')
    sysroot = Path(run('rustc', '+nightly-2026-11-09', '--print', 'sysroot').strip())
    llvm = sysroot / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    trials = []
    with tempfile.TemporaryDirectory(prefix='s03-d01.', dir=ROOT / '.reference') as temporary:
        scratch = Path(temporary)
        for repetition, evidence in enumerate(udp['repetitions'], 1):
            rows = []
            for case, source in zip(('wildcard', 'concrete'), evidence, strict=True):
                raw = directory / f'{case}-{repetition}.profraw'
                if sha(raw) != source['profile_sha256']:
                    raise ValueError(f'{case}-{repetition}: UDP raw profile differs')
                calls, site, export_sha = extract(raw, scratch, llvm)
                expected = (2, 0) if case == 'wildcard' else (0, 2)
                if ([call['count'] for call in calls] != [1, 1]
                        or site['function_count'] != 2
                        or (site['true_count'], site['false_count']) != expected
                        or any(site[field] != source['sites']['new'][field]
                               for field in site)):
                    raise ValueError(f'{case}-{repetition}: D01 attribution differs')
                rows.append({'case': source['case'], 'profile_sha256': sha(raw),
                             'export_sha256': export_sha, 'calls': calls,
                             'site': site, 'response_hex': source['response_hex'],
                             'exit_code': source['exit_code']})
            trials.append(rows)
    if (len({row['profile_sha256'] for trial in trials for row in trial}) != 4
            or [row['site'] for row in trials[0]] != [row['site'] for row in trials[1]]
            or len({row['site']['compiled_occurrence'] for trial in trials for row in trial}) != 1):
        raise ValueError('D01 repeated pair differs')
    return {'schema': 'technitiumdns-rs.s03-udp-d01-callsite-pair.v1',
            'crate_tree': pin['crate_tree'], 'binary_sha256': sha(BINARY),
            'ingress_sha256': sha(INGRESS), 'destination_sha256': sha(DESTINATION),
            'udp_evidence_sha256': sha(UDP), 'collector_sha256': sha(Path(__file__)),
            'repetitions': trials,
            'pair': {'site': 'S03-UDP-DEST-D01',
                     'cases': [row['case'] for row in trials[0]],
                     'compiled_occurrence': trials[0][0]['site']['compiled_occurrence'],
                     'callsite_proof': 'bind_dns and serve_datagrams each call Destination::new once on the same UDP socket',
                     'rule': 'unique-cause-compatible/single-condition-v1',
                     'verdict': 'eligible daemon release condition pair; independent review pending'},
            'review_status': 'pending independent review'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--udp-run', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    result = collect(args.udp_run.resolve())
    if args.replay:
        if result != json.loads(args.output.read_text()):
            raise ValueError('D01 raw profile replay differs')
    else:
        args.output.write_text(json.dumps(result, indent=2) + '\n')
    print('D01 two-call site attribution verified twice')


if __name__ == '__main__':
    main()
