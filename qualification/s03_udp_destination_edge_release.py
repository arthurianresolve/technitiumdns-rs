#!/usr/bin/env python3
"""Capture release-profile UDP destination edge decisions against current source."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'qualification'))
import s03_udp_destination_current_release as current_release

RECORD_PATH = ROOT / 'evidence/s03/udp-destination-edge-current.json'
BASE_RECORD_PATH = ROOT / 'evidence/s03/udp-destination-daemon-current.json'
SOURCE = Path('crates/tdns-transport/src/udp_destination.rs')
SENDMSG_SHIM = Path('qualification/s03_udp_destination_sendmsg_faults.c')
PKTINFO_SHIM = Path('tools/decision-coverage/s03_pktinfo.c')
SCHEMA = 'technitiumdns-rs.s03-udp-destination-edge-release.v1'
SHIM_FLAGS = ('-shared', '-fPIC', '-Wall', '-Wextra', '-Werror', '-O2')
CONFIGURATION = (
    'Linux x86_64; default-feature optimized release tdnsd; '
    'nightly condition instrumentation; isolated loopback network namespace'
)
SITE_DEFINITIONS = {
    'D04': {
        'expression': 'if sent != reply.len() {',
        'line': 86,
        'column': 12,
        'marker': 'Destination4send',
        'cases': ('full', 'short'),
        'expected': {'full': (0, 1), 'short': (1, 0)},
        'rule': 'unique-cause-compatible/single-condition-v1',
        'proof': 'Same wildcard listener and DNS reply; only sendmsg return value changes from full length to one byte.',
    },
    'D07': {
        'expression': 'if local.ip().is_unspecified() || local.ip().is_multicast() {',
        'line': 185,
        'column': 16,
        'marker': 'receive_with_destination',
        'cases': ('loopback', 'unspecified'),
        'expected': {'loopback': (0, 1), 'unspecified': (1, 0)},
        'rule': 'unique-cause-compatible/short-circuit-v1',
        'proof': 'Same wildcard listener and datagram; packet information changes only from 127.0.0.1 to 0.0.0.0. The multicast operand is false in the control and skipped when unspecified is true.',
    },
    'D10': {
        'expression': 'Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,',
        'line': 267,
        'column': 27,
        'marker': 'send_from_destination',
        'cases': ('io-error', 'would-block'),
        'expected': {'io-error': (0, 1), 'would-block': 'T+'},
        'rule': 'unique-cause-compatible/single-condition-v1',
        'proof': 'Same wildcard listener and DNS reply; only the injected sendmsg error changes from EIO to EAGAIN.',
    },
}
LIMITATIONS = [
    'This focused record covers D04, D07 and D10 only; it is not the complete S03-UDP-DEST release denominator.',
    'The syscall return values and packet-information mutation are isolated synthetic test inputs.',
    'D10 proves the WouldBlock guard outcome; the recorded client response and retry-call count are observations, not a claim that retry completion is guaranteed.',
    'LLVM emitted no MC/DC records. Candidate pairs earn no accepted coverage credit pending independent review.',
    'Non-Linux cfg paths and other source-only or unsupported destination decisions remain outside this capture.',
]
QUESTION = current_release.QUERY
REFUSED = bytes.fromhex('530181050001000000000000076578616d706c6504746573740000010001')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with path.open('rb') as file:
        return hashlib.file_digest(file, 'sha256').hexdigest()


def run(*command):
    return subprocess.check_output(command, cwd=ROOT, text=True).strip()


def git_blob(commit, path):
    return subprocess.check_output(['git', 'show', f'{commit}:{path.as_posix()}'], cwd=ROOT)


def safe_path(value):
    path = (ROOT / value).resolve()
    require(path.is_relative_to(ROOT), f'path escapes repository: {value}')
    return path


def source_lines():
    lines = (ROOT / SOURCE).read_text().splitlines()
    locations = {}
    for site, spec in SITE_DEFINITIONS.items():
        matches = [index for index, line in enumerate(lines, 1)
                   if line.strip() == spec['expression']
                   and (spec.get('line') is None or index == spec['line'])]
        require(len(matches) == 1, f'{site}: source decision missing or ambiguous')
        locations[site] = matches[0]
    return locations


def source_path_matches(path):
    return path.parts[-len(SOURCE.parts):] == SOURCE.parts


def llvm_tools():
    sysroot = run('rustc', f'+{current_release.TOOLCHAIN}', '--print', 'sysroot')
    return Path(sysroot) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'


def coverage(raw, binary, llvm, locations):
    profile = raw.with_suffix('.profdata')
    subprocess.run(
        [llvm / 'llvm-profdata', 'merge', '-sparse', raw, '-o', profile],
        cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    command = [
        llvm / 'llvm-cov', 'export', binary, f'-instr-profile={profile}',
        f'--include-filename-regex=(^|/){re.escape(SOURCE.as_posix())}$',
    ]
    exported = subprocess.check_output(command, cwd=ROOT, text=True)
    data = json.loads(exported)
    filenames = [Path(row['filename']) for unit in data['data'] for row in unit['files']]
    require(len(filenames) == 1 and source_path_matches(filenames[0]),
            'UDP destination coverage source is missing or ambiguous')
    result = {}
    for site, spec in SITE_DEFINITIONS.items():
        matches = []
        for unit in data['data']:
            for function in unit['functions']:
                if spec['marker'] not in function['name']:
                    continue
                for branch_index, branch in enumerate(function['branches']):
                    branch_path = Path(function['filenames'][branch[6]])
                    if (source_path_matches(branch_path) and branch[0] == locations[site]
                            and branch[1] == spec['column']):
                        matches.append((function, branch_index, branch))
        require(len(matches) == 1,
                f'{site}: compiled source mapping is missing or ambiguous ({len(matches)})')
        function, branch_index, branch = matches[0]
        true_count, false_count = branch[4:6]
        result[site] = {
            'compiled_occurrence': function['name'],
            'branch_index': branch_index,
            'line': branch[0],
            'column': branch[1],
            'function_count': function['count'],
            'true_count': true_count,
            'false_count': false_count,
            'mcdc_records': len(function.get('mcdc_records', [])),
        }
    return result, hashlib.sha256(exported.encode()).hexdigest()


def exchange():
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.settimeout(0.7)
        client.sendto(QUESTION, ('127.0.0.1', 54053))
        try:
            packet, peer = client.recvfrom(4096)
        except socket.timeout:
            return None, None
        require(peer == ('127.0.0.1', 54053), 'UDP reply source differs')
        require(not select.select([client], [], [], 0.05)[0], 'duplicate UDP response')
        return packet, peer


def capture_one(binary, run_dir, llvm, locations, site, variant, repetition, shims):
    name = f'{site.lower()}-{variant}-{repetition}'
    raw = run_dir / f'{name}.profraw'
    stdout_path = run_dir / f'{name}.stdout'
    stderr_path = run_dir / f'{name}.stderr'
    env = dict(os.environ, LLVM_PROFILE_FILE=str(raw))
    if site == 'D07':
        env.update(LD_PRELOAD=str(shims['pktinfo']), S03_PKTINFO=variant)
    else:
        env.update(LD_PRELOAD=str(shims['sendmsg']), S03_SENDMSG_MODE={
            'full': 'pass', 'short': 'short', 'io-error': 'io-error', 'would-block': 'would-block',
        }[variant])
    with stdout_path.open('wb') as stdout, stderr_path.open('wb') as stderr:
        process = subprocess.Popen(
            [str(binary), '--admin-listen', '127.0.0.1:0', '--dns-listen', '0.0.0.0:54053'],
            cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
        )
    try:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline and process.poll() is None:
            if b'DNS listening on 0.0.0.0:54053' in stdout_path.read_bytes():
                break
            time.sleep(0.02)
        else:
            raise ValueError(f'{name}: wildcard listener did not become ready')
        packet, peer = exchange()
        process.send_signal(signal.SIGTERM)
        exit_code = process.wait(timeout=10)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    stdout = stdout_path.read_bytes()
    stderr = stderr_path.read_bytes()
    profile_sites, export_digest = coverage(raw, binary, llvm, locations)
    should_reply = variant in ('full', 'loopback')
    if should_reply:
        require(packet == REFUSED and peer == ('127.0.0.1', 54053),
                f'{name}: expected exact REFUSED reply and listener source')
    elif site == 'D10' and variant == 'would-block':
        require(packet in (None, REFUSED)
                and (packet is None or peer == ('127.0.0.1', 54053)),
                f'{name}: WouldBlock retry response differs')
    else:
        require(packet is None and peer is None, f'{name}: rejection unexpectedly produced a reply')
    require(exit_code == 0, f'{name}: daemon exit differs')
    if site == 'D07':
        expected_log = ('lo IP_PKTINFO 127.0.0.1 -> 127.0.0.1' if variant == 'loopback'
                        else 'lo IP_PKTINFO 127.0.0.1 -> 0.0.0.0')
        require(stderr.decode().splitlines() == [expected_log], f'{name}: packet-info injection differs')
    else:
        expected_event = {
            'full': 'S03_SENDMSG mode=pass call=1 result=30',
            'short': 'S03_SENDMSG mode=short call=1 return=1',
            'io-error': 'S03_SENDMSG mode=io-error call=1 errno=EIO',
        }.get(variant)
        if expected_event:
            require(stderr.decode().splitlines() == [expected_event], f'{name}: sendmsg injection differs')
        else:
            events = stderr.decode().splitlines()
            require(events and events[0] == 'S03_SENDMSG mode=would-block call=1 errno=EAGAIN'
                    and all(line.startswith('S03_SENDMSG mode=would-block call=') for line in events),
                    f'{name}: WouldBlock retry observation differs')
    return {
        'case': f'S03-UDP-DEST-CURRENT-{site}-{variant.upper()}-R{repetition}',
        'site': site,
        'variant': variant,
        'repetition': repetition,
        'binary_sha256': sha(binary),
        'profile': raw.relative_to(ROOT).as_posix(),
        'profile_sha256': sha(raw),
        'stdout': stdout_path.relative_to(ROOT).as_posix(),
        'stdout_sha256': hashlib.sha256(stdout).hexdigest(),
        'stderr_path': stderr_path.relative_to(ROOT).as_posix(),
        'stderr': stderr.decode().splitlines(),
        'stderr_sha256': hashlib.sha256(stderr).hexdigest(),
        'reply_hex': packet.hex() if packet is not None else None,
        'reply_source': list(peer) if peer is not None else None,
        'exit_code': exit_code,
        'coverage_export_sha256': export_digest,
        'sites': profile_sites,
    }


def expected_pairs():
    return [
        (site, variant, repetition)
        for repetition in (1, 2)
        for site, spec in SITE_DEFINITIONS.items()
        for variant in spec['cases']
    ]


def validate_application(row):
    site, variant = row['site'], row['variant']
    if site == 'D04':
        replies = variant == 'full'
    elif site == 'D07':
        replies = variant == 'loopback'
    else:
        replies = False
    expected_reply = REFUSED.hex() if replies else None
    expected_source = ['127.0.0.1', 54053] if replies else None
    if site == 'D10' and variant == 'would-block':
        require(row['reply_hex'] in (None, REFUSED.hex())
                and (row['reply_hex'] is None or row['reply_source'] == ['127.0.0.1', 54053]),
                f"{row['case']}: WouldBlock retry response differs")
    else:
        require(row['reply_hex'] == expected_reply and row['reply_source'] == expected_source,
                f"{row['case']}: application response differs")
    if site == 'D07':
        expected_log = ('lo IP_PKTINFO 127.0.0.1 -> 127.0.0.1' if variant == 'loopback'
                        else 'lo IP_PKTINFO 127.0.0.1 -> 0.0.0.0')
        require(row['stderr'] == [expected_log], f"{row['case']}: packet-info injection differs")
        return
    expected_event = {
        'full': 'S03_SENDMSG mode=pass call=1 result=30',
        'short': 'S03_SENDMSG mode=short call=1 return=1',
        'io-error': 'S03_SENDMSG mode=io-error call=1 errno=EIO',
    }.get(variant)
    if expected_event:
        require(row['stderr'] == [expected_event], f"{row['case']}: sendmsg injection differs")
    else:
        events = row['stderr']
        require(events and events[0] == 'S03_SENDMSG mode=would-block call=1 errno=EAGAIN'
                and all(line.startswith('S03_SENDMSG mode=would-block call=') for line in events),
                f"{row['case']}: WouldBlock guard observation differs")


def derive_pairs(observations):
    by_key = {(row['site'], row['variant'], row['repetition']): row for row in observations}
    result = []
    for site, spec in SITE_DEFINITIONS.items():
        left_variant, right_variant = spec['cases']
        for repetition in (1, 2):
            left = by_key[site, left_variant, repetition]
            right = by_key[site, right_variant, repetition]
            left_site, right_site = left['sites'][site], right['sites'][site]
            require(left_site['compiled_occurrence'] == right_site['compiled_occurrence'],
                    f'{site}: pair crosses compiled occurrences')
            expected_names = [
                f'S03-UDP-DEST-CURRENT-{site}-{variant.upper()}-R{repetition}'
                for variant in (left_variant, right_variant)
            ]
            require([left['case'], right['case']] == expected_names,
                    f'{site}: stable case identity differs')
            for row, variant in ((left, left_variant), (right, right_variant)):
                counts = row['sites'][site]
                expected = spec['expected'][variant]
                observed = (counts['true_count'], counts['false_count'])
                matches = ((observed[0] > 0 and observed[1] == 0) if expected == 'T+'
                           else observed == expected)
                require(matches and counts['mcdc_records'] == 0,
                        f'{site}: condition outcome or MC/DC record differs')
            result.append({
                'id': f'S03-UDP-DEST-CURRENT.{site}.R{repetition}',
                'site': site,
                'cases': [left['case'], right['case']],
                'variants': [left_variant, right_variant],
                'compiled_occurrence': left_site['compiled_occurrence'],
                'branch_counts': [
                    [left_site['true_count'], left_site['false_count']],
                    [right_site['true_count'], right_site['false_count']],
                ],
                'rule': spec['rule'],
                'non_target_proof': spec['proof'],
                'verdict': 'candidate release-profile pair; independent review pending; no MC/DC credit',
            })
        symbols = {by_key[site, variant, repetition]['sites'][site]['compiled_occurrence']
                   for variant in spec['cases'] for repetition in (1, 2)}
        require(len(symbols) == 1, f'{site}: compiled occurrence changed between repetitions')
    return result


def validate_record(record, record_path):
    require(record.get('schema') == SCHEMA, 'record schema differs')
    require(record_path.resolve().is_relative_to(ROOT), 'record path escapes repository')
    base_record = json.loads(BASE_RECORD_PATH.read_text())
    current_release.validate_record(base_record, BASE_RECORD_PATH)
    require(record['base_record_sha256'] == sha(BASE_RECORD_PATH)
            and record['runtime_source_commit'] == base_record['source_commit']
            and record['binary'] == base_record['binary']
            and record['binary_sha256'] == base_record['binary_sha256'],
            'base current-source release identity differs')
    collector_commit = record['collector_commit']
    require(re.fullmatch(r'[0-9a-f]{40}', collector_commit) is not None,
            'collector commit is malformed')
    subprocess.run(['git', 'merge-base', '--is-ancestor', collector_commit, 'HEAD'],
                   cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    collector_digest = hashlib.sha256(git_blob(collector_commit, Path(__file__).resolve().relative_to(ROOT))).hexdigest()
    require(collector_digest == record['collector_sha256'], 'collector source digest differs')
    require(record['configuration'] == CONFIGURATION and record['limitations'] == LIMITATIONS,
            'configuration or limitation record differs')
    require(record.get('review_status') == 'independent review pending',
            'review status differs')
    binary = safe_path(record['binary'])
    require(sha(binary) == record['binary_sha256'], 'instrumented daemon binary differs')
    require(record['source_lines'] == source_lines(), 'source decision locations differ')
    require(record['input_sha256'] == {
        SOURCE.as_posix(): sha(ROOT / SOURCE),
        SENDMSG_SHIM.as_posix(): sha(ROOT / SENDMSG_SHIM),
        PKTINFO_SHIM.as_posix(): sha(ROOT / PKTINFO_SHIM),
    }, 'source or fixture inputs changed')
    expected_shims = {'sendmsg': SENDMSG_SHIM, 'pktinfo': PKTINFO_SHIM}
    require(set(record['shims']) == set(expected_shims), 'compiled shim inventory differs')
    for name, shim in record['shims'].items():
        source = expected_shims[name]
        require(shim['source'] == source.as_posix()
                and shim['source_sha256'] == sha(ROOT / source)
                and shim['compile_flags'] == list(SHIM_FLAGS)
                and sha(safe_path(shim['path'])) == shim['sha256'],
                f'{name}: compiled shim differs')
    toolchain = subprocess.check_output(['rustc', f'+{current_release.TOOLCHAIN}', '-Vv'], cwd=ROOT, text=True)
    require(record['toolchain'] == toolchain, 'instrumented toolchain identity differs')
    require(record['c_compiler'] == subprocess.check_output(['cc', '--version'], cwd=ROOT, text=True),
            'C fixture compiler identity differs')
    llvm = llvm_tools()
    locations = record['source_lines']
    require(len(record['observations']) == len(expected_pairs()), 'capture case count differs')
    actual_keys = [(row['site'], row['variant'], row['repetition']) for row in record['observations']]
    require(actual_keys == expected_pairs(), 'capture case order or identity differs')
    for row in record['observations']:
        require(row['binary_sha256'] == record['binary_sha256'] and row['exit_code'] == 0,
                f"{row['case']}: binary or daemon exit differs")
        raw = safe_path(row['profile'])
        require(sha(raw) == row['profile_sha256'], f"{row['case']}: profile digest differs")
        stdout = safe_path(row['stdout'])
        stderr = safe_path(row['stderr_path'])
        require(sha(stdout) == row['stdout_sha256'] and sha(stderr) == row['stderr_sha256']
                and stderr.read_text().splitlines() == row['stderr']
                and 'DNS listening on 0.0.0.0:54053' in stdout.read_text(),
                f"{row['case']}: daemon logs differ")
        validate_application(row)
        sites, digest = coverage(raw, binary, llvm, locations)
        require(sites == row['sites'] and digest == row['coverage_export_sha256'],
                f"{row['case']}: source-mapped condition profile differs")
    require(derive_pairs(record['observations']) == record['pairs'], 'candidate pair derivation differs')


def capture(record_path, run_dir_arg):
    if socket.if_nameindex() != [(1, 'lo')]:
        raise ValueError('capture requires a fresh unshare -Urn namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], cwd=ROOT, check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    base_record = json.loads(BASE_RECORD_PATH.read_text())
    current_release.validate_record(base_record, BASE_RECORD_PATH)
    collector_commit = run('git', 'rev-parse', 'HEAD')
    collector_path = Path(__file__).resolve().relative_to(ROOT)
    collector_digest = sha(Path(__file__))
    require(hashlib.sha256(git_blob(collector_commit, collector_path)).hexdigest() == collector_digest,
            'commit this collector before capturing evidence')
    run_dir = (run_dir_arg.resolve() if run_dir_arg else
               Path(tempfile.mkdtemp(prefix=f's03-udp-destination-edges-{collector_commit[:8]}-',
                                     dir=ROOT / '.reference')))
    require(run_dir.is_relative_to(ROOT), 'run directory escapes repository')
    run_dir.mkdir(parents=True, exist_ok=True)
    shims = {'sendmsg': run_dir / 'sendmsg-faults.so', 'pktinfo': run_dir / 'pktinfo.so'}
    subprocess.run(['cc', *SHIM_FLAGS,
                    '-o', shims['sendmsg'], ROOT / SENDMSG_SHIM], cwd=ROOT, check=True)
    subprocess.run(['cc', *SHIM_FLAGS,
                    '-o', shims['pktinfo'], ROOT / PKTINFO_SHIM], cwd=ROOT, check=True)
    binary = safe_path(base_record['binary'])
    llvm = llvm_tools()
    locations = source_lines()
    observations = []
    for site, variant, repetition in expected_pairs():
        row = capture_one(binary, run_dir, llvm, locations, site, variant, repetition, shims)
        observations.append(row)
        print(row['case'], flush=True)
    record = {
        'schema': SCHEMA,
        'runtime_source_commit': base_record['source_commit'],
        'collector_commit': collector_commit,
        'collector_sha256': collector_digest,
        'base_record_sha256': sha(BASE_RECORD_PATH),
        'configuration': CONFIGURATION,
        'toolchain': subprocess.check_output(['rustc', f'+{current_release.TOOLCHAIN}', '-Vv'],
                                             cwd=ROOT, text=True),
        'c_compiler': subprocess.check_output(['cc', '--version'], cwd=ROOT, text=True),
        'binary': base_record['binary'],
        'binary_sha256': base_record['binary_sha256'],
        'run_directory': run_dir.relative_to(ROOT).as_posix(),
        'shims': {
            name: {
                'path': path.relative_to(ROOT).as_posix(),
                'source': source.as_posix(),
                'source_sha256': sha(ROOT / source),
                'compile_flags': list(SHIM_FLAGS),
                'sha256': sha(path),
            }
            for name, path, source in (
                ('sendmsg', shims['sendmsg'], SENDMSG_SHIM),
                ('pktinfo', shims['pktinfo'], PKTINFO_SHIM),
            )
        },
        'source_lines': locations,
        'input_sha256': {
            SOURCE.as_posix(): sha(ROOT / SOURCE),
            SENDMSG_SHIM.as_posix(): sha(ROOT / SENDMSG_SHIM),
            PKTINFO_SHIM.as_posix(): sha(ROOT / PKTINFO_SHIM),
        },
        'observations': observations,
        'pairs': derive_pairs(observations),
        'limitations': LIMITATIONS,
        'review_status': 'independent review pending',
    }
    validate_record(record, record_path)
    record_path.parent.mkdir(parents=True, exist_ok=True)
    record_path.write_text(json.dumps(record, indent=2) + '\n')
    validate_record(json.loads(record_path.read_text()), record_path)
    print(record_path)
    print(json.dumps(record['pairs'], indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record', type=Path, default=RECORD_PATH)
    parser.add_argument('--run-dir', type=Path)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    if args.replay:
        path = args.replay.resolve()
        require(path.is_relative_to(ROOT), 'record path escapes repository')
        validate_record(json.loads(path.read_text()), path)
        print(f'replayed current-source UDP destination edge evidence: {path}')
        return
    path = args.record.resolve()
    require(path.is_relative_to(ROOT), 'record path escapes repository')
    capture(path, args.run_dir)


if __name__ == '__main__':
    main()
