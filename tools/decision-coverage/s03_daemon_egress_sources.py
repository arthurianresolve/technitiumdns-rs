#!/usr/bin/env python3
"""Measure outbound-source validation conditions in pinned release tdnsd."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / '.reference/s03-nightly-release.zwVtaX/target/release/tdnsd'
SOURCE = ROOT / 'crates/tdns-transport/src/egress.rs'
PIN = ROOT / 'evidence/s03/release-instrumentation-a7dd593.json'
MAP = ROOT / 'evidence/s03/release-scope-candidates-a7dd593.json'
CASES = (
    ('ipv4-valid', '--outbound-v4', '127.0.0.1', True),
    ('ipv4-unspecified', '--outbound-v4', '0.0.0.0', False),
    ('ipv4-multicast', '--outbound-v4', '224.0.0.1', False),
    ('ipv4-broadcast', '--outbound-v4', '255.255.255.255', False),
    ('ipv6-valid', '--outbound-v6', '::1', True),
    ('ipv6-unspecified', '--outbound-v6', '::', False),
    ('ipv6-multicast', '--outbound-v6', 'ff02::1', False),
    ('ipv6-mapped', '--outbound-v6', '::ffff:192.0.2.1', False),
    ('ipv6-linklocal-zero', '--outbound-v6', 'fe80::1', False),
    ('ipv6-linklocal-scoped', '--outbound-v6', '[fe80::1%1]:0', True),
    ('ipv6-port', '--outbound-v6', '[::1]:53', False),
)
PAIRS = (
    ('ipv4-unspecified', '180:34', 'ipv4-valid', 'ipv4-unspecified'),
    ('ipv4-multicast', '180:57', 'ipv4-valid', 'ipv4-multicast'),
    ('ipv4-broadcast', '180:78', 'ipv4-valid', 'ipv4-broadcast'),
    ('ipv6-unspecified', '183:17', 'ipv6-valid', 'ipv6-unspecified'),
    ('ipv6-multicast', '184:24', 'ipv6-valid', 'ipv6-multicast'),
    ('ipv6-mapped', '185:24', 'ipv6-valid', 'ipv6-mapped'),
    ('ipv6-linklocal', '186:25', 'ipv6-valid', 'ipv6-linklocal-zero'),
    ('ipv6-scope', '186:55', 'ipv6-linklocal-scoped', 'ipv6-linklocal-zero'),
    ('ipv6-port', '187:24', 'ipv6-valid', 'ipv6-port'),
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command):
    return subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True).stdout


def tools():
    root = Path(run('rustc', '+nightly-2026-11-09', '--print', 'sysroot').strip())
    return root / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'


def expected_locations():
    scope = json.loads(MAP.read_text())['scopes']['S03-EGRESS']
    return {f"{row['line']}:{row['column']}" for row in scope['sites']
            if row['path'] == 'crates/tdns-transport/src/egress.rs'
            and 180 <= row['line'] <= 188}


def sites(raw, output, llvm, locations):
    profile = output / f'{raw.stem}.profdata'
    run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
    exported = run(llvm / 'llvm-cov', 'export', BINARY,
                   f'-instr-profile={profile}', SOURCE)
    report = json.loads(exported)
    found = {}
    for data in report['data']:
        for function in data['functions']:
            if 'OutboundSources3new' not in function['name']:
                continue
            for branch in function['branches']:
                key = f'{branch[0]}:{branch[1]}'
                if key in locations and Path(function['filenames'][branch[6]]).resolve() == SOURCE:
                    if key in found:
                        raise ValueError(f'duplicate outbound source occurrence: {key}')
                    found[key] = {'compiled_occurrence': function['name'],
                                  'function_count': function['count'],
                                  'true_count': branch[4], 'false_count': branch[5]}
    if set(found) != locations or found['180:12']['function_count'] != 1:
        raise ValueError('daemon outbound source map differs')
    return found, hashlib.sha256(exported.encode()).hexdigest()


def application(case, valid, stdout, stderr, exit_code):
    lines = stdout.splitlines()
    if valid:
        if (exit_code != 0 or stderr or len(lines) < 2
                or not lines[0].startswith('admin listening on 127.0.0.1:')
                or not lines[1].startswith('DNS listening on 127.0.0.1:')):
            raise ValueError(f'{case}: expected daemon startup and clean exit')
        return 'accepted and cleanly stopped'
    if (exit_code != 2 or stdout
            or stderr != 'tdnsd: invalid configured DNS source address\n'):
        raise ValueError(f'{case}: expected invalid source rejection')
    return 'rejected invalid source'


def pair(rows, name, location, accepted, rejected):
    first, second = rows[accepted], rows[rejected]
    left, right = first['sites'][location], second['sites'][location]
    if (first['application'] != 'accepted and cleanly stopped'
            or second['application'] != 'rejected invalid source'
            or left['compiled_occurrence'] != right['compiled_occurrence']
            or left['function_count'] != 1 or right['function_count'] != 1
            or (left['true_count'], left['false_count']) != (0, 1)
            or (right['true_count'], right['false_count']) != (1, 0)):
        raise ValueError(f'{name}: daemon source pair is not isolated')
    return {'id': f'S03-EGRESS-SOURCE.{name}.C1', 'location': location,
            'cases': [first['case'], second['case']],
            'compiled_occurrence': left['compiled_occurrence'],
            'method': 'masking pair; skipped later operands remain distinct',
            'verdict': 'eligible daemon release condition pair; independent review pending'}


def pairs(repetitions):
    selected = []
    for trial in repetitions:
        rows = {name: row for (name, _, _, _), row in zip(CASES, trial, strict=True)}
        selected.append([pair(rows, *definition) for definition in PAIRS])
    if selected[0] != selected[1]:
        raise ValueError('daemon source pairs differ between repetitions')
    return selected[0]


def collect(output):
    pinned = json.loads(PIN.read_text())
    if (sha(BINARY) != pinned['nightly_condition_mapper']['binary_sha256']
            or run('git', 'rev-parse', 'HEAD:crates').strip() != pinned['crate_tree']):
        raise ValueError('pinned daemon binary or runtime source differs')
    llvm = tools()
    locations = expected_locations()
    repetitions = []
    for repetition in (1, 2):
        rows = []
        for case, flag, value, valid in CASES:
            stem = f'{case}-{repetition}'
            raw = output / f'{stem}.profraw'
            command = [str(BINARY), '--admin-listen', '127.0.0.1:0',
                       '--dns-listen', '127.0.0.1:0', '--upstream-udp',
                       '127.0.0.1:54099', flag, value]
            process = subprocess.Popen(command, cwd=ROOT,
                                       env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                time.sleep(0.5)
                if valid and process.poll() is None:
                    process.send_signal(signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise ValueError(f'{case}: daemon did not exit cleanly')
            verdict = application(case, valid, stdout, stderr, process.returncode)
            if not raw.is_file():
                raise ValueError(f'{case}: raw profile missing')
            (output / f'{stem}.stdout').write_text(stdout)
            (output / f'{stem}.stderr').write_text(stderr)
            mapped, export_sha = sites(raw, output, llvm, locations)
            rows.append({'case': f'S03-EGRESS-SOURCE-{case.upper()}',
                         'variant': case, 'input': {'flag': flag, 'value': value},
                         'application': verdict, 'exit_code': process.returncode,
                         'stdout': stdout, 'stderr': stderr,
                         'stdout_sha256': sha(output / f'{stem}.stdout'),
                         'stderr_sha256': sha(output / f'{stem}.stderr'),
                         'profile_sha256': sha(raw), 'export_sha256': export_sha,
                         'sites': mapped})
        repetitions.append(rows)
    if len({row['profile_sha256'] for trial in repetitions for row in trial}) != 22:
        raise ValueError('daemon outbound source profiles are not independent')
    return {'schema': 'technitiumdns-rs.s03-daemon-egress-source-pairs.v1',
            'crate_tree': pinned['crate_tree'], 'source_sha256': sha(SOURCE),
            'scope_map_sha256': sha(MAP), 'collector_sha256': sha(Path(__file__)),
            'binary_sha256': sha(BINARY), 'repetitions': repetitions,
            'pairs': pairs(repetitions),
            'unreachable_cli_condition': 'egress.rs:188:24 flowinfo: CLI cannot construct nonzero IPv6 flowinfo',
            'review_status': 'pending independent review'}


def replay(output):
    record = json.loads((output / 'observations.json').read_text())
    pinned = json.loads(PIN.read_text())
    if (record['crate_tree'] != pinned['crate_tree']
            or record['source_sha256'] != sha(SOURCE)
            or record['scope_map_sha256'] != sha(MAP)
            or record['collector_sha256'] != sha(Path(__file__))
            or record['binary_sha256'] != sha(BINARY)):
        raise ValueError('daemon outbound source replay identity differs')
    llvm = tools()
    locations = expected_locations()
    for repetition, trial in enumerate(record['repetitions'], 1):
        for (case, flag, value, valid), row in zip(CASES, trial, strict=True):
            stem = f'{case}-{repetition}'
            raw = output / f'{stem}.profraw'
            stdout = output / f'{stem}.stdout'
            stderr = output / f'{stem}.stderr'
            if (sha(raw) != row['profile_sha256']
                    or sha(stdout) != row['stdout_sha256']
                    or sha(stderr) != row['stderr_sha256']
                    or row['case'] != f'S03-EGRESS-SOURCE-{case.upper()}'
                    or row['input'] != {'flag': flag, 'value': value}
                    or row['stdout'] != stdout.read_text()
                    or row['stderr'] != stderr.read_text()
                    or row['application'] != application(
                        case, valid, stdout.read_text(), stderr.read_text(), row['exit_code'])):
                raise ValueError(f'{case}: raw application observation differs')
            mapped, export_sha = sites(raw, output, llvm, locations)
            if mapped != row['sites'] or export_sha != row['export_sha256']:
                raise ValueError(f'{case}: raw branch replay differs')
    if pairs(record['repetitions']) != record['pairs']:
        raise ValueError('daemon outbound source pair replay differs')
    print(f'replayed 22 tdnsd outbound source profiles: {output}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    if args.replay:
        replay(args.replay.resolve())
        return
    output = Path(tempfile.mkdtemp(prefix='s03-daemon-egress.', dir=ROOT / '.reference'))
    record = collect(output)
    (output / 'observations.json').write_text(json.dumps(record, indent=2) + '\n')
    replay(output)
    print(output / 'observations.json')


if __name__ == '__main__':
    main()
