#!/usr/bin/env python3
"""Verify paired socket and fuzz evidence for the MI-006 public encoder."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REPORT = ROOT / 'evidence/s03/udp-boundaries/requalification-c1ee97d7/fuzz-runs.json'
INPUTS = (
    'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'fuzz/Cargo.toml',
    'fuzz/Cargo.lock', 'fuzz/fuzz_targets/udp_response_budget.rs',
    'fuzz/udp-budget.tsv', 'fuzz/udp-response-budget-dnssec.tsv',
    'fuzz/seed_corpus.py', 'fuzz/udp_budget_cases.py',
    'vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire',
    'vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_a.wire',
)
REGRESSION_INPUT = 'fuzz/udp-response-budget-regressions.tsv'
DNSSEC_MANIFEST = 'fuzz/udp-response-budget-dnssec.tsv'
DNSSEC_FIXTURES = (
    'vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire',
    'vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_a.wire',
)
RUNS = (
    ('msrv', '1.99.1', 'none', 10000,
     'CARGO_BUILD_JOBS=1 cargo +1.99.1 fuzz run --fuzz-dir fuzz --sanitizer none udp_response_budget <synthetic-corpus> -- -runs=10000 -max_len=8192 -seed=20261221'),
    ('asan', 'nightly-2026-11-09', 'address', 100000,
     'CARGO_BUILD_JOBS=1 cargo +nightly-2026-11-09 fuzz run --fuzz-dir fuzz --sanitizer address udp_response_budget <synthetic-corpus> -- -runs=100000 -max_len=8192 -seed=20261221'),
)
ARTIFACT_KEYS = ('msrv-binary', 'msrv-log', 'asan-binary', 'asan-log')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git_blob(root, commit, path):
    try:
        return subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=root)
    except subprocess.CalledProcessError as error:
        raise ValueError(f'input is missing from source commit: {path}') from error


def optional_git_blob(root, commit, path):
    result = subprocess.run(
        ['git', 'cat-file', '-e', f'{commit}:{path}'], cwd=root,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
    )
    if result.returncode == 128:
        return None
    require(result.returncode == 0, f'cannot inspect source input: {path}')
    return git_blob(root, commit, path)


def corpus_summary(data):
    names = set()
    sizes = []
    for line in data.decode('ascii').splitlines():
        fields = line.split('\t')
        require(len(fields) == 3, 'UDP seed corpus row shape differs')
        name, encoded, expected = fields
        require(name and name not in names and expected, 'UDP seed corpus identity differs')
        names.add(name)
        sizes.append(len(base64.b64decode(encoded, validate=True)))
    require(len(sizes) == 109, 'UDP seed corpus does not contain 109 cases')
    return {
        'cases': len(sizes), 'bytes': sum(sizes),
        'minimum_case_bytes': min(sizes), 'maximum_case_bytes': max(sizes),
        'fixture_sha256': sha(data),
    }


def regression_corpus_summary(data, dnssec_manifest, dnssec_fixtures):
    names = set()
    sizes = []
    material = []
    for line in data.decode('ascii').splitlines():
        fields = line.split('\t')
        require(len(fields) == 2, 'retained regression seed row shape differs')
        name, encoded = fields
        seed = base64.b64decode(encoded, validate=True)
        require(name and name not in names and len(seed) >= 17,
                'retained regression seed identity differs')
        names.add(name)
        prefix, wire = seed[:5], seed[5:]
        require(prefix == b'\x01\x02\x00\x04\xd0' and len(wire) >= 12,
                'retained regression budget differs')
        counts = struct.unpack_from('!4H', wire, 4)
        require(counts == (1, 1, 0, 26),
                'retained regression response shape differs')
        offset = 12
        while offset < len(wire) and wire[offset] != 0:
            length = wire[offset]
            require(length <= 63 and offset + length < len(wire),
                    'retained regression question name differs')
            offset += length + 1
        require(offset + 5 <= len(wire), 'retained regression question is truncated')
        offset += 1
        kind = struct.unpack_from('!H', wire, offset)[0]
        require(kind in (64, 65), 'retained regression is not SVCB or HTTPS')
        sizes.append(len(seed))
        material.append((name, seed))

    expected_dnssec = {
        'mldsa44-dnskey': 'vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire',
        'mldsa44-signed-a': 'vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_a.wire',
    }
    if dnssec_manifest is None:
        require(len(sizes) == 3, 'retained regression corpus does not contain three seeds')
        return {
            'cases': len(sizes), 'bytes': sum(sizes),
            'minimum_case_bytes': min(sizes), 'maximum_case_bytes': max(sizes),
            'fixture_sha256': sha(data),
        }

    dnssec_rows = dnssec_manifest.decode('ascii').splitlines()
    require(len(dnssec_rows) == len(expected_dnssec),
            'DNSSEC UDP regression manifest does not contain two fixtures')
    for line in dnssec_rows:
        fields = line.split('\t')
        require(len(fields) == 2, 'DNSSEC UDP regression row shape differs')
        name, path = fields
        require(expected_dnssec.get(name) == path and name not in names,
                'DNSSEC UDP regression identity differs')
        names.add(name)
        wire = dnssec_fixtures.get(path)
        require(isinstance(wire, bytes) and 1232 < len(wire) <= 8192,
                f'{name}: signed fixture size differs')
        require(len(wire) >= 17 and struct.unpack_from('!H', wire, 2)[0] & 0x8000,
                f'{name}: fixture is not a DNS response')
        questions, answers = struct.unpack_from('!2H', wire, 4)
        require(questions == 1 and answers >= 2, f'{name}: signed response sections differ')
        offset = 12
        while offset < len(wire) and wire[offset] != 0:
            length = wire[offset]
            require(length <= 63 and offset + length < len(wire),
                    f'{name}: malformed DNSSEC question name')
            offset += length + 1
        require(offset + 5 <= len(wire), f'{name}: DNSSEC question is truncated')
        kind = struct.unpack_from('!H', wire, offset + 1)[0]
        require(kind == (48 if name.endswith('dnskey') else 1),
                f'{name}: DNSSEC question type differs')
        seed = b'\x01\x04\xd0\x04\xd0' + wire
        sizes.append(len(seed))
        material.append((name, seed))

    require(len(sizes) == 5, 'UDP response regression corpus does not contain five seeds')
    digest = hashlib.sha256()
    for name, seed in sorted(material):
        digest.update(name.encode('ascii') + b'\0' + seed)
    return {
        'cases': len(sizes), 'bytes': sum(sizes),
        'minimum_case_bytes': min(sizes), 'maximum_case_bytes': max(sizes),
        'fixture_sha256': digest.hexdigest(),
    }


def verify(report, *, root=ROOT, artifacts=None):
    require(type(report) is dict and
            report.get('schema') == 'technitiumdns-rs.s03-udp-fuzz-run.v2' and
            report.get('case_id') == 'S03-UDP-002',
            'unsupported MI-006 fuzz report')
    commit = report.get('source_commit')
    require(isinstance(commit, str) and re.fullmatch(r'[0-9a-f]{40}', commit),
            'fuzz source commit is invalid')
    subprocess.check_output(['git', 'rev-parse', '--verify', f'{commit}^{{commit}}'], cwd=root)

    has_dnssec_manifest = optional_git_blob(root, commit, DNSSEC_MANIFEST) is not None
    expected_inputs = {}
    for path in INPUTS:
        if path in DNSSEC_FIXTURES and not has_dnssec_manifest:
            continue
        blob = optional_git_blob(root, commit, path)
        if blob is None:
            require(path in {DNSSEC_MANIFEST, *DNSSEC_FIXTURES},
                    f'fuzz source input is missing: {path}')
            continue
        expected_inputs[path] = sha(blob)
    regression_data = optional_git_blob(root, commit, REGRESSION_INPUT)
    if regression_data is not None:
        expected_inputs[REGRESSION_INPUT] = sha(regression_data)
    require(report.get('inputs_sha256') == expected_inputs,
            'fuzz inputs or one of the Cargo lockfiles differs from the recorded source')
    expected_runtime = {
        name: subprocess.check_output(['git', 'rev-parse', f'{commit}:{name}'], cwd=root,
                                      text=True).strip()
        for name in ('crates', 'vendor')
    }
    require(report.get('runtime_source') == expected_runtime,
            'fuzz runtime source trees differ')
    summary = corpus_summary(git_blob(root, commit, 'fuzz/udp-budget.tsv'))
    require(report.get('seed_corpus') == summary,
            'fuzz seed corpus identity or size differs')
    if regression_data is None:
        require('regression_corpus' not in report,
                'report names retained regression seeds absent from its source commit')
        regressions = {'cases': 0}
    else:
        dnssec_manifest = optional_git_blob(root, commit, DNSSEC_MANIFEST)
        dnssec_fixtures = (
            {path: git_blob(root, commit, path) for path in DNSSEC_FIXTURES}
            if dnssec_manifest is not None else {}
        )
        regressions = regression_corpus_summary(
            regression_data, dnssec_manifest, dnssec_fixtures
        )
        require(report.get('regression_corpus') == regressions,
                'retained regression seed corpus identity or size differs')
    require(report.get('host') == 'x86_64-unknown-linux-gnu' and
            report.get('cargo_fuzz') == 'cargo-fuzz 0.13.2' and
            report.get('build_jobs') == 1 and
            report.get('scope') == ('Bounded executions over the public UDP response encoder. '
                                    'The record includes the dedicated fuzz Cargo.lock and is not '
                                    'exhaustive proof over all inputs.'),
            'fuzz host or build tool identity differs')
    execution_environment = report.get('execution_environment')
    if execution_environment is not None:
        # The target can live on a scratch volume or in an isolated local
        # directory. Neither location changes the compiler or execution budget.
        locations = ('external temporary build volume; path omitted',
                     'isolated temporary target directory; path omitted')
        require(any(execution_environment == {
            'cargo_profile_release_debug': '0',
            'cargo_incremental': '0',
            'asan_build_target': location,
        } for location in locations), 'fuzz build environment differs from the recorded resource-constrained run')
    native_compiler = report.get('native_compiler')
    require(type(native_compiler) is dict and
            set(native_compiler) == {'cc', 'cxx', 'kernel',
                                     'cc_environment_override', 'cxx_environment_override'} and
            all(isinstance(native_compiler.get(name), str) and native_compiler[name]
                for name in ('cc', 'cxx', 'kernel')) and
            all(type(native_compiler.get(name)) is bool
                for name in ('cc_environment_override', 'cxx_environment_override')),
            'native fuzz compiler or kernel identity is missing')

    runs = report.get('runs')
    require(isinstance(runs, list) and len(runs) == len(RUNS),
            'fuzz run count differs')
    for row, (role, toolchain, sanitizer, executions, command) in zip(runs, RUNS, strict=True):
        require(type(row) is dict and row.get('command') == command and row.get('toolchain') == toolchain and
                row.get('sanitizer') == sanitizer and row.get('executions') == executions and
                row.get('max_len_bytes') == 8192 and row.get('seed') == 20261221 and
                row.get('native_exit') == 0 and
                row.get('result') == ('completed; no crash or AddressSanitizer report' if sanitizer == 'address'
                                      else 'completed; no crash or target failure') and
                all(re.fullmatch(r'[0-9a-f]{64}', row.get(field, '')) for field in
                    ('fuzzer_binary_sha256', 'captured_log_sha256')),
                f'{role} fuzz run contract or evidence digest differs')

    if artifacts is not None:
        require(set(artifacts) == set(ARTIFACT_KEYS),
                'provide all four fuzzer binaries and run logs for artifact verification')
        mapping = {
            'msrv-binary': runs[0]['fuzzer_binary_sha256'],
            'msrv-log': runs[0]['captured_log_sha256'],
            'asan-binary': runs[1]['fuzzer_binary_sha256'],
            'asan-log': runs[1]['captured_log_sha256'],
        }
        for name, path in artifacts.items():
            data = Path(path).read_bytes()
            require(sha(data) == mapping[name], f'{name} digest differs')
            if name.endswith('-log'):
                count = 10000 if name.startswith('msrv') else 100000
                require(re.search(rb'#' + str(count).encode() + rb'\s+DONE', data) is not None and
                        f'Done {count} runs in'.encode() in data,
                        f'{name} does not retain the completed run count')

    return {
        'case': 'S03-UDP-002', 'source_commit': commit,
        'seed_cases': summary['cases'],
        'regression_seed_cases': regressions['cases'],
        'executions': sum(row['executions'] for row in runs),
        'artifact_files_verified': len(artifacts) if artifacts is not None else 0,
        'qualification_credit': 0,
    }


def parse_artifact(value):
    label, separator, path = value.partition('=')
    if not separator or label not in ARTIFACT_KEYS or not path:
        raise ValueError('artifacts must use an allowed LABEL=PATH')
    return label, path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, default=DEFAULT_REPORT)
    parser.add_argument('--comparison', type=Path,
                        help='paired UDP/TCP comparison JSON (defaults beside --report)')
    parser.add_argument('--fuzz-only', action='store_true',
                        help='verify the source-bound fuzz run without claiming a paired UDP/TCP replay')
    parser.add_argument('--artifact', action='append', default=[], metavar='LABEL=PATH')
    args = parser.parse_args()
    try:
        artifacts = dict(parse_artifact(value) for value in args.artifact)
        if len(artifacts) != len(args.artifact):
            raise ValueError('artifact labels must be unique')
        fuzz = verify(json.loads(args.report.read_text()), artifacts=artifacts or None)
        if args.fuzz_only:
            result = fuzz | {'udp_tcp_replay': 'not included'}
        else:
            comparison_path = args.comparison or args.report.with_name('comparison.json')
            from compare_udp_boundaries import verify as verify_comparison
            comparison_report = json.loads(comparison_path.read_text())
            comparison = verify_comparison(comparison_report)
            require(comparison_report['source_commit'] == fuzz['source_commit'],
                    'UDP/TCP comparison and fuzz source commits differ')
            result = fuzz | {'udp_tcp_counts': comparison}
    except (OSError, UnicodeError, ValueError, TypeError, KeyError,
            subprocess.CalledProcessError) as error:
        parser.exit(2, f'MI-006 fuzz evidence rejected: {error}\n')
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
