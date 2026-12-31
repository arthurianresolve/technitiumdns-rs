#!/usr/bin/env python3
"""Capture or replay current-source UDP destination decisions in release tdnsd."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools/reference'))
import runtime_source as runtime_source_policy

SOURCE = Path('crates/tdns-transport/src/udp_destination.rs')
LOCKFILE = Path('Cargo.lock')
RECORD_SCHEMA = 'technitiumdns-rs.s03-udp-destination-current-release.v3'
RUNTIME_SOURCE_PATHS = (
    'crates', 'vendor', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml',
    '.cargo', 'tools/reference/runtime_source.py',
)
NON_PRODUCTION_TARGET_DIRS = frozenset({'tests', 'benches', 'examples'})
TOOLCHAIN = 'nightly-2026-11-09'
FLAGS = '-C instrument-coverage -Z coverage-options=condition'
BUILD_ENVIRONMENT = {
    'CARGO_INCREMENTAL': '0',
    'CARGO_PROFILE_RELEASE_DEBUG': '0',
}
CONFIGURATION = (
    'Linux x86_64; default features; optimized release; '
    'isolated nightly condition instrumentation'
)
BUILD_COMMAND = (
    'cargo', f'+{TOOLCHAIN}', 'build', '--release', '--locked', '--offline',
    '-p', 'tdnsd', '--bin', 'tdnsd',
)
QUERY = (
    bytes.fromhex('530101000001000000000000')
    + b'\x07example\x04test\x00'
    + bytes.fromhex('00010001')
)
SITES = {
    'new': ('if bound.ip().is_unspecified() {', 'Destination3new'),
    'receive': ('if self.bound.ip().is_unspecified() {', 'Destination7receive'),
    'send': ('let sent = if self.bound.ip().is_unspecified() {', 'Destination4send'),
}
LIMITATIONS = [
    'This focused run maps D01-D03 only; it is not the complete S03-UDP-DEST release denominator.',
    'The run does not exercise short sends, ancillary-data rejection branches, '
    'read/write retries, or non-Linux cfg paths.',
    'LLVM emitted no MC/DC records; candidate branch pairs earn no accepted coverage credit.',
]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with path.open('rb') as file:
        return hashlib.file_digest(file, 'sha256').hexdigest()


def write_record(path, record):
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode='w', encoding='utf-8', dir=path.parent,
            prefix=f'.{path.name}.', suffix='.tmp', delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)
            temporary.write(json.dumps(record, indent=2) + '\n')
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def safe_path(value):
    path = (ROOT / value).resolve()
    require(path.is_relative_to(ROOT), f'path escapes repository: {value}')
    return path


def git_blob(commit, path):
    return subprocess.check_output(
        ['git', 'show', f'{commit}:{path.as_posix()}'], cwd=ROOT,
    )


def collector_source_sha(commit):
    """Hash the collector as published, even when the replay code has changed."""
    relative = Path(__file__).resolve().relative_to(ROOT)
    return hashlib.sha256(git_blob(commit, relative)).hexdigest()


def runtime_objects(commit):
    entries = subprocess.check_output(
        ['git', 'ls-tree', '-r', '-z', commit, '--', *RUNTIME_SOURCE_PATHS], cwd=ROOT,
    )
    result = {'.cargo': None}
    for entry in filter(None, entries.split(b'\0')):
        metadata, raw_path = entry.split(b'\t', 1)
        path = raw_path.decode()
        parts = path.split('/')
        if (len(parts) > 3 and parts[0] in ('crates', 'vendor')
                and parts[2] in NON_PRODUCTION_TARGET_DIRS
                and path.endswith('.rs')):
            # Cargo does not link standalone integration tests, examples, or
            # benchmarks into the release daemon. Keep inline modules in src/
            # covered because production code can depend on their cfg shape.
            continue
        result[path] = metadata.split()[2].decode()
    require(all(value is not None for path, value in result.items() if path != '.cargo'),
            'runtime source snapshot is incomplete')
    return result


def require_clean_runtime_source():
    dirty = runtime_source_policy.dirty_runtime_inputs(ROOT)
    ignored_config = subprocess.check_output(
        ['git', 'ls-files', '--others', '--ignored', '--exclude-standard',
         '--', '.cargo'], cwd=ROOT, text=True,
    ).strip()
    require(not dirty and not ignored_config, 'runtime source is dirty or has untracked config')


def source_lines():
    lines = (ROOT / SOURCE).read_text().splitlines()
    result = {}
    for name, (expression, _) in SITES.items():
        matches = [number for number, line in enumerate(lines, 1)
                   if line.strip() == expression]
        require(len(matches) == 1, f'{name}: source decision missing or ambiguous')
        result[name] = matches[0]
    return result


def llvm_tools():
    sysroot = subprocess.check_output(
        ['rustc', f'+{TOOLCHAIN}', '--print', 'sysroot'], cwd=ROOT, text=True,
    ).strip()
    return Path(sysroot) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'


def mapped_branch(report, name, line):
    marker = SITES[name][1]
    matches = []
    for unit in report['data']:
        for function in unit['functions']:
            if marker not in function['name']:
                continue
            for branch in function['branches']:
                filename = Path(function['filenames'][branch[6]])
                if branch[0] == line and source_path_matches(filename):
                    matches.append((function, branch))
    require(len(matches) == 1,
            f'{name}: compiled source mapping is missing or ambiguous ({len(matches)})')
    function, branch = matches[0]
    true_count, false_count = branch[4:6]
    require(true_count + false_count == function['count'],
            f'{name}: branch and function evaluation counts differ')
    return {
        'compiled_occurrence': function['name'],
        'line': line,
        'column': branch[1],
        'function_count': function['count'],
        'true_count': true_count,
        'false_count': false_count,
        'mcdc_records': len(function.get('mcdc_records', [])),
    }


def source_path_matches(filename):
    """Match coverage debug paths across detached worktree roots."""
    suffix = SOURCE.parts
    return filename.parts[-len(suffix):] == suffix


def coverage(raw, binary, llvm, lines):
    """Export the one compiled UDP source even after its build checkout is gone."""
    profile = raw.with_suffix('.profdata')
    subprocess.run(
        [str(llvm / 'llvm-profdata'), 'merge', '-sparse', str(raw), '-o', str(profile)],
        cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    # A positional filename makes LLVM consult the build host's filesystem.
    # Filter the embedded paths directly and check the selection in the same export.
    command = [str(llvm / 'llvm-cov'), 'export', str(binary), f'-instr-profile={profile}',
               f'--include-filename-regex=(^|/){re.escape(SOURCE.as_posix())}$']
    exported = subprocess.check_output(command, cwd=ROOT, text=True)
    data = json.loads(exported)
    filenames = [Path(file['filename']) for unit in data['data'] for file in unit['files']]
    require(len(filenames) == 1 and source_path_matches(filenames[0]),
            'UDP destination coverage source is missing or ambiguous')
    sites = {name: mapped_branch(data, name, lines[name]) for name in SITES}
    return sites, hashlib.sha256(exported.encode()).hexdigest()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def observe(binary, case, repetition, run_dir, env, llvm, lines):
    port = free_port()
    address = '0.0.0.0' if case == 'wildcard' else '127.0.0.1'
    stem = f'{case}-{repetition}'
    raw = run_dir / f'{stem}.profraw'
    stdout = run_dir / f'{stem}.stdout'
    stderr = run_dir / f'{stem}.stderr'
    with stdout.open('wb') as out, stderr.open('wb') as err:
        daemon = subprocess.Popen(
            [str(binary), '--admin-listen', '127.0.0.1:0',
             '--dns-listen', f'{address}:{port}'],
            cwd=ROOT, env=dict(env, LLVM_PROFILE_FILE=str(raw)),
            stdin=subprocess.DEVNULL, stdout=out, stderr=err,
        )
    try:
        time.sleep(0.7)
        require(daemon.poll() is None, f'{case}: daemon exited before the query')
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            client.sendto(QUERY, ('127.0.0.1', port))
            reply, peer = client.recvfrom(512)
        require(peer == ('127.0.0.1', port), f'{case}: response source differs')
        require(reply[:4] == bytes.fromhex('53018105') and len(reply) == 30
                and reply[12:] == QUERY[12:], f'{case}: refusal response differs')
    finally:
        if daemon.poll() is None:
            daemon.send_signal(signal.SIGTERM)
        try:
            exit_code = daemon.wait(timeout=10)
        except subprocess.TimeoutExpired as error:
            daemon.kill()
            daemon.wait()
            raise ValueError(f'{case}: daemon did not stop') from error
    require(exit_code == 0 and raw.is_file(), f'{case}: daemon exit or profile differs')
    sites, export_digest = coverage(raw, binary, llvm, lines)
    expected = case == 'wildcard'
    for name, site in sites.items():
        observed = site['true_count'] > 0
        require(observed == expected and (site['false_count'] == 0 if expected
                                          else site['true_count'] == 0),
                f'{case}: {name} has unexpected branch outcomes')
    case_id = f'S03-UDP-DEST-CURRENT-{case.upper()}-{repetition}'
    return {
        'case': case_id,
        'listener': case,
        'listener_endpoint': [address, port],
        'response_hex': reply.hex(),
        'response_source': list(peer),
        'exit_code': exit_code,
        'binary_sha256': sha(binary),
        'profile': raw.relative_to(ROOT).as_posix(),
        'profile_sha256': sha(raw),
        'stdout': stdout.relative_to(ROOT).as_posix(),
        'stdout_sha256': sha(stdout),
        'stderr': stderr.relative_to(ROOT).as_posix(),
        'stderr_sha256': sha(stderr),
        'coverage_export_sha256': export_digest,
        'sites': sites,
    }


def pairs(observations):
    by_case = {row['case']: row for row in observations}
    result = []
    for repetition in (1, 2):
        wildcard = by_case[f'S03-UDP-DEST-CURRENT-WILDCARD-{repetition}']
        concrete = by_case[f'S03-UDP-DEST-CURRENT-CONCRETE-{repetition}']
        for name in SITES:
            left, right = wildcard['sites'][name], concrete['sites'][name]
            require(left['compiled_occurrence'] == right['compiled_occurrence'],
                    f'{name}: pair crosses compiled occurrences')
            require(left['true_count'] > 0 and left['false_count'] == 0
                    and right['true_count'] == 0 and right['false_count'] > 0,
                    f'{name}: wildcard/concrete branch pair differs')
            result.append({
                'id': f'S03-UDP-DEST-CURRENT.{name}.R{repetition}',
                'cases': [wildcard['case'], concrete['case']],
                'compiled_occurrence': left['compiled_occurrence'],
                'evaluations_per_case': [left['function_count'], right['function_count']],
                'verdict': 'candidate branch pair; independent review pending; no MC/DC credit',
            })
    return result


def validate_record(record, record_path):
    require(record.get('schema') == RECORD_SCHEMA, 'record schema differs')
    require(record_path.resolve().is_relative_to(ROOT), 'record path escapes repository')
    for label in ('source_commit', 'collector_source_commit'):
        commit = record.get(label)
        require(isinstance(commit, str) and re.fullmatch(r'[0-9a-f]{40}', commit),
                f'{label} is malformed')
        subprocess.run(
            ['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
            cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    require(collector_source_sha(record['collector_source_commit'])
            == record.get('collector_sha256'),
            'collector source digest differs from its recorded collector commit')
    require(record.get('runtime_source') == runtime_objects(record['source_commit'])
            and runtime_source_policy.same_runtime_source(
                ROOT, record['source_commit'], 'HEAD'),
            'committed runtime source differs from capture')
    require_clean_runtime_source()
    require(record.get('configuration') == CONFIGURATION
            and record.get('flags') == FLAGS
            and record.get('build_environment') == BUILD_ENVIRONMENT
            and record.get('build_command') == list(BUILD_COMMAND),
            'release configuration or command differs')
    toolchain = subprocess.check_output(
        ['rustc', f'+{TOOLCHAIN}', '-Vv'], cwd=ROOT, text=True,
    )
    require(record.get('toolchain') == toolchain, 'instrumented toolchain identity differs')
    require(record.get('review_status') == 'pending independent review'
            and record.get('decision') == (
                'D01-D03 branch outcomes observed in two same-binary release repetitions; '
                'review pending and no MC/DC credit'),
            'coverage disposition differs')
    require(record.get('limitations') == LIMITATIONS, 'coverage limitations differ')
    require(set(record['inputs_sha256']) == {SOURCE.as_posix(), LOCKFILE.as_posix()},
            'source input inventory differs')
    for relative, expected in record['inputs_sha256'].items():
        require(sha(safe_path(relative)) == expected, f'current input differs: {relative}')
        require(hashlib.sha256(git_blob(record['source_commit'], Path(relative))).hexdigest()
                == expected, f'pinned input differs: {relative}')
    build_log = safe_path(record['build_log'])
    require(sha(build_log) == record['build_log_sha256'], 'release build log differs')
    binary = safe_path(record['binary'])
    require(sha(binary) == record['binary_sha256'], 'release daemon binary differs')
    llvm = llvm_tools()
    lines = source_lines()
    require(record['source_lines'] == lines, 'source decision locations differ')
    require(len(record['observations']) == 4, 'four daemon observations required')
    expected_cases = [
        f'S03-UDP-DEST-CURRENT-{case.upper()}-{repetition}'
        for repetition in (1, 2) for case in ('wildcard', 'concrete')
    ]
    require([row.get('case') for row in record['observations']] == expected_cases,
            'daemon observation order or identity differs')
    for row in record['observations']:
        require(row['binary_sha256'] == record['binary_sha256'] and row['exit_code'] == 0,
                f"{row.get('case')}: binary or daemon exit differs")
        raw = safe_path(row['profile'])
        stdout = safe_path(row['stdout'])
        stderr = safe_path(row['stderr'])
        require(sha(raw) == row['profile_sha256'], f"{row['case']}: profile digest differs")
        require(sha(stdout) == row['stdout_sha256'] and sha(stderr) == row['stderr_sha256'],
                f"{row['case']}: daemon log digest differs")
        response = bytes.fromhex(row['response_hex'])
        listener = row['listener']
        endpoint = row['listener_endpoint']
        expected_listener = '0.0.0.0' if listener == 'wildcard' else '127.0.0.1'
        require(listener in ('wildcard', 'concrete')
                and type(endpoint) is list and len(endpoint) == 2
                and endpoint[0] == expected_listener
                and type(endpoint[1]) is int and 0 < endpoint[1] < 65536
                and row['response_source'] == ['127.0.0.1', endpoint[1]]
                and response[:4] == bytes.fromhex('53018105')
                and len(response) == 30 and response[12:] == QUERY[12:],
                f"{row['case']}: application response differs")
        sites, export_digest = coverage(raw, binary, llvm, lines)
        require(sites == row['sites'] and export_digest == row['coverage_export_sha256'],
                f"{row['case']}: compiled branch map differs")
    require(pairs(record['observations']) == record['pairs'], 'candidate branch pairs differ')
    require(all(row['sites'][name]['mcdc_records'] == 0
                for row in record['observations'] for name in SITES),
            'unexpected MC/DC record appeared')


def capture(args):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    collector_digest = sha(Path(__file__).resolve())
    require(collector_digest == collector_source_sha(commit),
            'commit the collector before capturing release observations')
    require_clean_runtime_source()
    runtime_source = runtime_objects(commit)
    require(runtime_source == runtime_objects('HEAD')
            and runtime_source_policy.same_runtime_source(ROOT, commit, 'HEAD'),
            'working and committed runtime source differ')
    (ROOT / '.reference').mkdir(exist_ok=True)
    run_dir = args.run_dir.resolve() if args.run_dir else Path(tempfile.mkdtemp(
        prefix=f's03-udp-destination-current-{commit[:8]}-', dir=ROOT / '.reference'))
    require(run_dir.is_relative_to(ROOT), 'run directory escapes repository')
    run_dir.mkdir(parents=True, exist_ok=True)
    target = args.target_dir.resolve()
    require(target.is_relative_to(ROOT), 'target directory escapes repository')
    target.mkdir(parents=True, exist_ok=True)
    temporary = run_dir / 'tmp'
    temporary.mkdir(exist_ok=True)
    env = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(target), TMPDIR=str(temporary),
               **BUILD_ENVIRONMENT)
    build_log = run_dir / 'build.log'
    with build_log.open('wb') as log:
        built = subprocess.run(BUILD_COMMAND, cwd=ROOT, env=env, stdout=log,
                               stderr=subprocess.STDOUT, check=False)
    require(built.returncode == 0, f'release build failed with exit {built.returncode}')
    binary = target / 'release/tdnsd'
    require(binary.is_file(), 'release daemon is missing after build')
    lines = source_lines()
    llvm = llvm_tools()
    observations = [observe(binary, case, repetition, run_dir, env, llvm, lines)
                    for repetition in (1, 2)
                    for case in ('wildcard', 'concrete')]
    inputs = {
        SOURCE.as_posix(): sha(ROOT / SOURCE),
        LOCKFILE.as_posix(): sha(ROOT / LOCKFILE),
    }
    record = {
        'schema': RECORD_SCHEMA,
        'source_commit': commit,
        'collector_source_commit': commit,
        'runtime_source': runtime_source,
        'configuration': CONFIGURATION,
        'build_environment': BUILD_ENVIRONMENT,
        'toolchain': subprocess.check_output(
            ['rustc', f'+{TOOLCHAIN}', '-Vv'], cwd=ROOT, text=True,
        ),
        'flags': FLAGS,
        'build_command': list(BUILD_COMMAND),
        'build_log': build_log.relative_to(ROOT).as_posix(),
        'build_log_sha256': sha(build_log),
        'binary': binary.relative_to(ROOT).as_posix(),
        'binary_sha256': sha(binary),
        'collector_sha256': collector_digest,
        'inputs_sha256': inputs,
        'source_lines': lines,
        'observations': observations,
        'pairs': pairs(observations),
        'decision': (
            'D01-D03 branch outcomes observed in two same-binary release repetitions; '
            'review pending and no MC/DC credit'
        ),
        'limitations': LIMITATIONS,
        'review_status': 'pending independent review',
    }
    destination = args.record.resolve() if args.record else run_dir / 'observations.json'
    require(destination.is_relative_to(ROOT), 'record path escapes repository')
    destination.parent.mkdir(parents=True, exist_ok=True)
    validate_record(record, destination)
    write_record(destination, record)
    validate_record(json.loads(destination.read_text()), destination)
    print(destination)
    print(json.dumps(record['pairs'], indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target-dir', type=Path,
                        default=ROOT / 'target/s03-udp-destination-current-release')
    parser.add_argument('--run-dir', type=Path)
    parser.add_argument('--record', type=Path)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    if args.replay:
        record_path = args.replay.resolve()
        require(record_path.is_relative_to(ROOT), 'record path escapes repository')
        record = json.loads(record_path.read_text())
        validate_record(record, record_path)
        print(f'replayed current-source UDP destination release evidence: {record_path}')
        return
    capture(args)


if __name__ == '__main__':
    main()
