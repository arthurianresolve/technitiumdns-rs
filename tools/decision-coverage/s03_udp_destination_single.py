#!/usr/bin/env python3
"""Measure isolated UDP destination receive and truncation pairs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/reference'))

from runtime_source import capture_runtime_source, objects, validate_runtime_source

RUST = Path(__file__).with_suffix('.rs')
SOURCE = ROOT / 'crates/tdns-transport/src/udp_destination.rs'
TOOLCHAIN = 'nightly-2026-11-09'
FLAGS = '-C instrument-coverage -Z coverage-options=condition'
CASES = ('wildcard', 'concrete', 'truncated')
SCHEMA = 'technitiumdns-rs.s03-udp-destination-harness-pairs.v2'
CONTROLS = ['wrong binary', 'same case', 'reused profile', 'wrong occurrence',
            'lost outcome', 'failed application', 'merged cases']


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command, env=None, timeout=30):
    try:
        result = subprocess.run(command, cwd=ROOT, env=env, text=True, check=True,
                                capture_output=True, timeout=timeout)
    except subprocess.CalledProcessError as error:
        sys.stderr.write(error.stderr)
        raise
    return result.stdout


def locations(text):
    statements = {
        'receive': ('if self.bound.ip().is_unspecified() {', 'self.bound.ip().is_unspecified()'),
        'truncation': ('if message.flags.contains(MsgFlags::MSG_TRUNC) {',
                       'message.flags.contains(MsgFlags::MSG_TRUNC)'),
    }
    found = {}
    for name, (statement, condition) in statements.items():
        matches = [(number, line.index(condition) + 1)
                   for number, line in enumerate(text.splitlines(), 1) if line.strip() == statement]
        if len(matches) != 1:
            raise ValueError(f'{name}: receive condition missing or ambiguous')
        line, column = matches[0]
        found[name] = dict(line=line, column=column)
    return found


def check_binding(text):
    module = '../../' + SOURCE.relative_to(ROOT).as_posix()
    if text.count(f'#[path = "{module}"]') != 1:
        raise ValueError('receive harness module binding differs')
    return module


def prepare_harness():
    # Both tools/decision-coverage and .reference/<run> are two levels
    # below the checkout. Preserve the exact source bytes in each fresh crate.
    module = check_binding(RUST.read_text())
    parent = ROOT / '.reference'
    parent.mkdir(exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix='s03-udp-receive.', dir=parent))
    if (output / module).resolve(strict=True) != SOURCE.resolve(strict=True):
        raise ValueError('receive harness module resolves outside the captured source')
    shutil.copyfile(RUST, output / 'harness.rs')
    return output


def compiled_source(artifact):
    # LLVM records the module relative to the build's harness, including
    # both ".." components. Never resolve a producer path on the audit host.
    harness = Path(artifact['target']['src_path'])
    run_dir = harness.parent
    if (not harness.is_absolute() or '..' in harness.parts or harness.name != 'harness.rs'
            or run_dir.parent.name != '.reference' or not run_dir.name.startswith('s03-udp-receive.')
            or artifact['manifest_path'] != str(run_dir / 'Cargo.toml')):
        raise ValueError('receive build source path differs')
    return run_dir / check_binding(RUST.read_text())


def branch(report, location, marker, source):
    found = []
    for data in report['data']:
        for function in data['functions']:
            if marker not in function['name']:
                continue
            for item in function['branches']:
                if (item[0], item[1]) != (location['line'], location['column']):
                    continue
                index = item[6]
                if type(index) is not int or not 0 <= index < len(function['filenames']):
                    raise ValueError('receive source file index differs')
                if function['filenames'][index] == str(source):
                    found.append((function, item))
    if len(found) != 1:
        raise ValueError(f'receive source mapping is ambiguous: {len(found)}')
    function, item = found[0]
    if (type(function['count']) is not int or function['count'] != 1
            or any(type(value) is not int or value < 0 for value in item[4:6])
            or sum(item[4:6]) != 1):
        raise ValueError('receive evaluation was not isolated')
    return {'compiled_occurrence': function['name'], 'line': item[0],
            'column': item[1], 'function_count': function['count'],
            'true_count': item[4], 'false_count': item[5]}


def select_pair(first, second, *, truncation=False):
    key = 'truncation_site' if truncation else 'site'
    left, right = first[key], second[key]
    expected_cases = ['S03-UDP-DEST-RECEIVE-WILDCARD',
                      'S03-UDP-DEST-RECEIVE-' + ('TRUNCATED' if truncation else 'CONCRETE')]
    expected_counts = [[0, 1], [1, 0]] if truncation else [[1, 0], [0, 1]]
    if ([first['case'], second['case']] != expected_cases
            or first['binary_sha256'] != second['binary_sha256']
            or first['profile_sha256'] == second['profile_sha256']
            or first['application'] != 'pass' or second['application'] != 'pass'
            or left['compiled_occurrence'] != right['compiled_occurrence']
            or any(type(site['function_count']) is not int or site['function_count'] != 1
                   or any(type(site[key]) is not int for key in ('true_count', 'false_count'))
                   for site in (left, right))
            or [[site['true_count'], site['false_count']] for site in (left, right)] != expected_counts):
        raise ValueError('receive pair is not isolated')
    return dict(site='S03-UDP-DEST-D05' if truncation else 'S03-UDP-DEST-D02',
                cases=expected_cases, compiled_occurrence=left['compiled_occurrence'],
                verdict='eligible harness singleton pair; independent review pending')


def worker(binary, case):
    parent = os.environ.get('TDNS_RECEIVE_PARENT_NETNS')
    current = os.readlink('/proc/self/ns/net')
    links = [row['ifname'] for row in json.loads(run('ip', '-j', 'link'))]
    routes = {family: json.loads(run('ip', '-j', family, 'route')) for family in ('-4', '-6')}
    if not parent or current == parent or links != ['lo'] or any(routes.values()):
        raise ValueError('receive worker requires an isolated loopback namespace')
    run('ip', 'link', 'set', 'lo', 'up')
    with subprocess.Popen([str(binary), case], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as process:
        try:
            stdout, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise
        if process.returncode or stderr:
            raise ValueError(f'receive harness failed: {stderr}')
        print(json.dumps(dict(parent_netns=parent, netns=current, links=links,
                              routes=routes, pid=process.pid, exit_code=process.returncode, stdout=stdout)))


def execution(raw):
    if (any(type(raw[key]) is not str or re.fullmatch(r'net:\[[0-9]+\]', raw[key]) is None
            for key in ('netns', 'parent_netns'))
            or raw['netns'] == raw['parent_netns'] or raw['links'] != ['lo']
            or raw['routes'] != {'-4': [], '-6': []}
            or type(raw['pid']) is not int or raw['pid'] <= 0
            or type(raw['exit_code']) is not int or raw['exit_code'] != 0):
        raise ValueError('receive raw namespace or process identity differs')
    return dict(pid=raw['pid'], exit_code=0, isolated_loopback=True)


def replay(output):
    report = json.loads((output / 'observations.json').read_text())
    if report['schema'] != SCHEMA:
        raise ValueError('current replay requires source-bound v2 receive evidence')
    validate_runtime_source(report['runtime_source'], ROOT, report['source_commit'])
    for path, digest in report['inputs'].items():
        if sha(ROOT / path) != digest:
            raise ValueError(f'receive replay source differs: {path}')
    binary = output / 'binary'
    if report['binary_sha256'] != sha(binary) or report['source_sha256'] != sha(SOURCE):
        raise ValueError('replay binary or adapter source differs')
    if report['harness_sha256'] != sha(RUST) or report['collector_sha256'] != sha(Path(__file__)):
        raise ValueError('replay harness or collector differs')
    build = report['build']
    if (sha(output / 'build.jsonl') != build['build_log_sha256']
            or sha(output / 'Cargo.lock') != build['harness_lock_sha256']
            or sha(output / 'Cargo.toml') != build['manifest_sha256']
            or sha(output / 'harness.rs') != build['harness_overlay_sha256']
            or (output / 'harness.rs').read_bytes() != RUST.read_bytes()
            or sha(binary) != build['binary_sha256']):
        raise ValueError('receive replay build identity differs')
    artifacts = [json.loads(line) for line in (output / 'build.jsonl').read_text().splitlines() if line.startswith('{')]
    artifact, = [row for row in artifacts if row.get('reason') == 'compiler-artifact'
                 and row.get('executable') and row['target']['name'] == 's03-udp-receive']
    if artifact['fresh'] is not False:
        raise ValueError('receive harness reused a preceding build')
    source = compiled_source(artifact)
    llvm = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    selected = locations(SOURCE.read_text())
    if report['source_sites'] != selected:
        raise ValueError('receive replay source coordinates differ')
    for repetition, observations in enumerate((report['observations'],
                                                report['repeated_observations']), 1):
        for case, observation in zip(CASES,
                                     observations, strict=True):
            stem = f'{case}-{repetition}'
            raw = output / f'{stem}.profraw'
            profile = output / f'{stem}.replay.profdata'
            if sha(raw) != observation['profile_sha256']:
                raise ValueError(f'{stem}: raw profile differs')
            if (output / f'{stem}.stdout').read_text().strip() != observation['stdout']:
                raise ValueError(f'{stem}: application output differs')
            worker_file = output / f'{stem}.worker.json'
            raw_worker = json.loads(worker_file.read_bytes())
            if (sha(worker_file) != observation['worker_sha256']
                    or execution(raw_worker) != observation['execution']
                    or raw_worker['stdout'].strip() != observation['stdout']):
                raise ValueError(f'{stem}: receive worker evidence differs')
            run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
            export = run(llvm / 'llvm-cov', 'export', binary,
                         f'-instr-profile={profile}', SOURCE)
            if (sha(output / f'{stem}.json') != observation['export_sha256']
                    or hashlib.sha256(export.encode()).hexdigest() != observation['export_sha256']):
                raise ValueError(f'{stem}: original export differs')
            decoded = json.loads(export)
            if branch(decoded, selected['receive'], 'Destination7receive', source) != observation['site']:
                raise ValueError(f'{stem}: replay branch differs')
            if observation['truncation_site'] is not None and branch(
                    decoded, selected['truncation'], 'receive_with_destination', source) != observation['truncation_site']:
                raise ValueError(f'{stem}: replay truncation branch differs')
    print(f'replayed six isolated UDP receive profiles: {output}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay', type=Path)
    parser.add_argument('--target-dir', type=Path)
    parser.add_argument('--worker', nargs=2, metavar=('BINARY', 'CASE'))
    args = parser.parse_args()
    if args.worker:
        worker(Path(args.worker[0]).resolve(), args.worker[1])
        return
    if args.replay:
        replay(args.replay.resolve())
        return
    commit = run('git', 'rev-parse', 'HEAD').strip()
    snapshot = capture_runtime_source(ROOT, commit)
    sources = (SOURCE, RUST, Path(__file__), ROOT / 'Cargo.lock')
    inputs = {str(path.relative_to(ROOT)): sha(path) for path in sources}
    for path, digest in inputs.items():
        if hashlib.sha256(subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT)).hexdigest() != digest:
            raise ValueError(f'receive collector input is not committed: {path}')
    selected = locations(SOURCE.read_text())
    output = prepare_harness()
    manifest = output / 'Cargo.toml'
    manifest.write_text(f'''[package]
name = "s03-udp-receive"
version = "0.1.0"
edition = "2024"
rust-version = "1.99.1"

[workspace]

[[bin]]
name = "s03-udp-receive"
path = "harness.rs"

[dependencies]
libc = "=0.2.191"
nix = {{ version = "=0.30.1", features = ["net", "uio"] }}
tokio = {{ version = "=1.54.1", features = ["net", "rt", "time"] }}
''')
    llvm = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    shutil.copyfile(ROOT / 'Cargo.lock', output / 'Cargo.lock')
    run('cargo', f'+{TOOLCHAIN}', 'metadata', '--offline', '--format-version=1', '--manifest-path', str(manifest))
    packages = lambda path: {(row['name'], row['version']) for row in tomllib.loads(path.read_text())['package']}
    if packages(output / 'Cargo.lock') - packages(ROOT / 'Cargo.lock') - {('s03-udp-receive', '0.1.0')}:
        raise ValueError('receive harness dependency versions differ from workspace lockfile')
    target = args.target_dir.resolve() if args.target_dir else output / 'target'
    env = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(target),
               LLVM_PROFILE_FILE=str(output / 'compiler-%m-%p.profraw'))
    build = run('cargo', f'+{TOOLCHAIN}', 'build', '--offline', '--locked', '--release',
                '--manifest-path', str(manifest), '--message-format=json', env=env, timeout=600)
    (output / 'build.jsonl').write_text(build)
    artifacts = [json.loads(line) for line in build.splitlines() if line.startswith('{')]
    artifact, = [row for row in artifacts if row.get('reason') == 'compiler-artifact'
                 and row.get('executable') and row['target']['name'] == 's03-udp-receive']
    if artifact['fresh'] is not False:
        raise ValueError('receive harness reused a preceding build')
    source = compiled_source(artifact)
    if source != output / check_binding(RUST.read_text()):
        raise ValueError('receive build belongs to another harness directory')
    binary = output / 'binary'
    shutil.copy2(artifact['executable'], binary)
    binary_digest = sha(binary)
    observations = []
    repeated = []
    for repetition in (1, 2):
        for case in CASES:
            stem = f'{case}-{repetition}'
            raw = output / f'{stem}.profraw'
            profile = output / f'{stem}.profdata'
            exported = output / f'{stem}.json'
            worker_json = run('unshare', '-Urn', sys.executable, '-B', str(Path(__file__).resolve()),
                              '--worker', str(output / 'binary'), case,
                              env=dict(env, LLVM_PROFILE_FILE=str(raw),
                                       TDNS_RECEIVE_PARENT_NETNS=os.readlink('/proc/self/ns/net')))
            worker_file = output / f'{stem}.worker.json'
            worker_file.write_text(worker_json)
            raw_worker = json.loads(worker_json)
            observed_execution = execution(raw_worker)
            stdout = raw_worker['stdout']
            expected = ('truncated rejected oversized packet\n' if case == 'truncated'
                        else f'{case} received one packet from ')
            if not stdout.startswith(expected):
                raise ValueError(f'{case}: application observation differs')
            (output / f'{stem}.stdout').write_text(stdout)
            run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
            export = run(llvm / 'llvm-cov', 'export', binary,
                         f'-instr-profile={profile}', SOURCE)
            exported.write_text(export)
            decoded = json.loads(export)
            site = branch(decoded, selected['receive'], 'Destination7receive', source)
            if (site['true_count'], site['false_count']) != ((0, 1) if case == 'concrete' else (1, 0)):
                raise ValueError(f'{case}: branch outcome differs')
            truncation_site = (branch(decoded, selected['truncation'], 'receive_with_destination', source)
                               if case != 'concrete' else None)
            if truncation_site is not None and (
                    truncation_site['true_count'], truncation_site['false_count']) != (
                    (1, 0) if case == 'truncated' else (0, 1)):
                raise ValueError(f'{case}: truncation outcome differs')
            entry = {'case': f'S03-UDP-DEST-RECEIVE-{case.upper()}',
                     'application': 'pass', 'stdout': stdout.strip(),
                     'binary_sha256': binary_digest, 'profile_sha256': sha(raw),
                     'export_sha256': sha(exported), 'site': site,
                     'execution': observed_execution, 'worker_sha256': sha(worker_file),
                     'truncation_site': truncation_site}
            (observations if repetition == 1 else repeated).append(entry)
    if observations[0]['site']['compiled_occurrence'] != observations[1]['site']['compiled_occurrence']:
        raise ValueError('compiled occurrences differ')
    if [row['site'] for row in observations] != [row['site'] for row in repeated]:
        raise ValueError('repeated branch observations differ')
    controls = []
    for label, key, value in (
            ('wrong binary', 'binary_sha256', 'wrong'),
            ('same case', 'case', observations[0]['case']),
            ('reused profile', 'profile_sha256', observations[0]['profile_sha256']),
            ('wrong occurrence', None, None), ('lost outcome', None, None),
            ('failed application', 'application', 'failed')):
        changed = json.loads(json.dumps(observations[1]))
        if key:
            changed[key] = value
        elif label == 'wrong occurrence':
            changed['site']['compiled_occurrence'] = 'wrong'
        else:
            changed['site']['false_count'] = 0
        try:
            select_pair(observations[0], changed)
        except ValueError:
            controls.append(label)
        else:
            raise ValueError(f'receive negative control accepted: {label}')
    merged = output / 'merged.profdata'
    run(llvm / 'llvm-profdata', 'merge', output / 'wildcard-1.profraw',
        output / 'concrete-1.profraw', '-o', merged)
    exported = run(llvm / 'llvm-cov', 'export', output / 'binary', f'-instr-profile={merged}', SOURCE)
    try:
        branch(json.loads(exported), selected['receive'], 'Destination7receive', source)
    except ValueError:
        controls.append('merged cases')
    else:
        raise ValueError('receive negative control accepted: merged cases')
    validate_runtime_source(snapshot, ROOT, commit)
    if inputs != {str(path.relative_to(ROOT)): sha(path) for path in sources}:
        raise ValueError('receive source changed during collection')
    record = {'schema': SCHEMA, 'source_commit': commit, 'runtime_source': snapshot, 'inputs': inputs,
              'crate_tree': objects(ROOT, commit)['crates'], 'source_sha256': sha(SOURCE), 'source_sites': selected,
              'harness_sha256': sha(RUST), 'collector_sha256': sha(Path(__file__)),
              'binary_sha256': binary_digest, 'profile': 'nightly optimized release harness',
              'observations': observations, 'repeated_observations': repeated,
              'pairs': [select_pair(observations[0], observations[1]),
                        select_pair(observations[0], observations[2], truncation=True)],
              'build': dict(compiler=run('rustc', f'+{TOOLCHAIN}', '--version', '--verbose').splitlines(),
                            flags=FLAGS, profile='release', target='x86_64-unknown-linux-gnu',
                            binary_sha256=binary_digest, build_log_sha256=sha(output / 'build.jsonl'),
                            harness_lock_sha256=sha(output / 'Cargo.lock'), manifest_sha256=sha(manifest),
                            harness_overlay_sha256=sha(output / 'harness.rs'), fresh_harness=True),
              'controls_rejected': controls, 'review_status': 'pending independent review',
              'daemon_release_credit': False, 'accepted_pair_credit': 0,
              'release_critical_denominator': None, 'release_coverage_percent': None}
    (output / 'observations.json').write_text(json.dumps(record, indent=2) + '\n')
    print(output / 'observations.json')


if __name__ == '__main__':
    main()
