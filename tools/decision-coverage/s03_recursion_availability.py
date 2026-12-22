#!/usr/bin/env python3
"""Isolate the resolver-availability checks in pinned release tdnsd."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / '.reference/s03-nightly-release.zwVtaX/target/release/tdnsd'
PIN = ROOT / 'evidence/s03/release-instrumentation-a7dd593.json'
SOURCE = ROOT / 'crates/tdns-engine/src/lib.rs'
EXISTING = ROOT / 'evidence/s03/daemon-recursion-pair-e3ab05b.json'
QUESTION = b'\x07example\x04test\x00' + bytes.fromhex('00010001')
QUERY = bytes.fromhex('530101000001000000000000') + QUESTION
REFUSED = bytes.fromhex('530181050001000000000000') + QUESTION
ANSWER = (bytes.fromhex('530181800001000100000000') + QUESTION
          + bytes.fromhex('c00c000100010000003c0004c0000235'))
SITES = {'allowed': (244, 35, '8dispatch'),
         'dispatch_resolver': (244, 46, '8dispatch'),
         'route_resolver': (392, 12, '5route')}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command):
    return subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True).stdout


def llvm_tools():
    root = Path(run('rustc', '+nightly-2026-11-09', '--print', 'sysroot').strip())
    return root / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def sites(raw, scratch, llvm):
    profile = scratch / f'{raw.stem}.profdata'
    run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
    export = run(llvm / 'llvm-cov', 'export', BINARY,
                 f'-instr-profile={profile}', SOURCE)
    report = json.loads(export)
    found = {name: [] for name in SITES}
    for data in report['data']:
        for function in data['functions']:
            if not function['count'] or 'ConfiguredResolver' not in function['name']:
                continue
            for branch in function['branches']:
                if Path(function['filenames'][branch[6]]).resolve() != SOURCE:
                    continue
                for name, (line, column, marker) in SITES.items():
                    if (branch[0], branch[1]) == (line, column) and marker in function['name']:
                        found[name].append((function, branch))
    result = {}
    for name, matches in found.items():
        if len(matches) != 1 or matches[0][0]['count'] != 1:
            raise ValueError(f'{name}: active compiled occurrence ambiguous')
        function, branch = matches[0]
        result[name] = {'compiled_occurrence': function['name'],
                        'function_count': function['count'],
                        'true_count': branch[4], 'false_count': branch[5]}
    return result, hashlib.sha256(export.encode()).hexdigest()


def observe(output, repetition, llvm):
    raw = output / f'no-resolver-{repetition}.profraw'
    port = free_port()
    policy = output / 'allow.json'
    process = subprocess.Popen([str(BINARY), '--admin-listen', '127.0.0.1:0',
                                '--dns-listen', f'127.0.0.1:{port}',
                                '--blocking-config', str(policy)], cwd=ROOT,
                               env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(0.7)
        if process.poll() is not None:
            raise ValueError('no-resolver daemon exited before query')
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(4)
            client.sendto(QUERY, ('127.0.0.1', port))
            response, peer = client.recvfrom(1024)
        if response != REFUSED or peer != ('127.0.0.1', port):
            raise ValueError('no-resolver allowed-client refusal differs')
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
        try:
            stdout, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise ValueError('no-resolver daemon did not exit cleanly')
    if process.returncode != 0 or stderr or not raw.is_file():
        raise ValueError('no-resolver daemon exit or profile differs')
    measured, export_sha = sites(raw, output, llvm)
    if ({name: (row['true_count'], row['false_count']) for name, row in measured.items()}
            != {'allowed': (1, 0), 'dispatch_resolver': (0, 1),
                'route_resolver': (1, 0)}):
        raise ValueError('no-resolver condition outcomes differ')
    return {'case': 'S03-RECURSE-005', 'variant': 'explicit-allow-no-resolver',
            'response_hex': response.hex(), 'reply_source_ip': peer[0],
            'reply_source_port_matches_listener': peer[1] == port,
            'upstream_request_count': None, 'exit_code': process.returncode,
            'stdout_sha256': hashlib.sha256(stdout.encode()).hexdigest(),
            'stderr_sha256': hashlib.sha256(stderr.encode()).hexdigest(),
            'profile_sha256': sha(raw), 'export_sha256': export_sha,
            'sites': measured}


def pairs(trials):
    if len(trials) != 2 or len({row['no_resolver']['profile_sha256'] for row in trials}) != 2:
        raise ValueError('two independent availability trials required')
    selected = []
    for name, outcomes in (('dispatch_resolver', ((0, 1), (1, 0))),
                           ('route_resolver', ((1, 0), (0, 1)))):
        symbols = set()
        for trial in trials:
            no, yes = trial['no_resolver'], trial['resolver']
            left, right = no['sites'][name], yes['sites'][name]
            symbols.update((left['compiled_occurrence'], right['compiled_occurrence']))
            if ((left['true_count'], left['false_count']) != outcomes[0]
                    or (right['true_count'], right['false_count']) != outcomes[1]
                    or any(row['function_count'] != 1 for row in (left, right))
                    or (no['sites']['allowed']['true_count'],
                        no['sites']['allowed']['false_count']) != (1, 0)
                    or (yes['sites']['allowed']['true_count'],
                        yes['sites']['allowed']['false_count']) != (1, 0)):
                raise ValueError(f'{name}: resolver availability pair differs')
        if len(symbols) != 1:
            raise ValueError(f'{name}: compiled occurrence differs')
        selected.append({'id': f'S03-RECURSE.{name}.C{2 if name == "dispatch_resolver" else 1}',
                         'cases': ['S03-RECURSE-005', 'S03-RECURSE-001'],
                         'compiled_occurrence': symbols.pop(),
                         'non_target_proof': 'same loopback peer, RD and explicit allow policy; only resolver availability changes',
                         'rule': 'unique-cause-compatible/recursion-v1',
                         'verdict': 'eligible daemon release condition pair; independent review pending'})
    return selected


def collect(output, resolver_run):
    pin = json.loads(PIN.read_text())
    existing = json.loads(EXISTING.read_text())
    if (sha(BINARY) != pin['nightly_condition_mapper']['binary_sha256']
            or run('git', 'rev-parse', 'HEAD:crates').strip() != pin['crate_tree']):
        raise ValueError('pinned daemon identity differs')
    policy = output / 'allow.json'
    policy.write_text(json.dumps({
        'cache_directory': str(output / 'cache'), 'clients': ['127.0.0.1/32'],
        'advanced': {'groups': [{'name': 'empty'}]},
    }))
    llvm = llvm_tools()
    trials = []
    for repetition in (1, 2):
        no = observe(output, repetition, llvm)
        yes_raw = resolver_run / f'allowed-{repetition}.profraw'
        yes_record = existing['repetitions'][repetition - 1][2]
        if sha(yes_raw) != yes_record['profile_sha256']:
            raise ValueError('existing resolver-allowed raw profile differs')
        yes_sites, yes_export_sha = sites(yes_raw, output, llvm)
        if ({name: (row['true_count'], row['false_count']) for name, row in yes_sites.items()}
                != {'allowed': (1, 0), 'dispatch_resolver': (1, 0),
                    'route_resolver': (0, 1)}):
            raise ValueError('resolver-allowed condition outcomes differ')
        yes = {'case': yes_record['case'], 'variant': yes_record['variant'],
               'response_hex': yes_record['reply_hex'],
               'upstream_request_count': yes_record['upstream_request_count'],
               'profile_sha256': sha(yes_raw), 'export_sha256': yes_export_sha,
               'sites': yes_sites}
        trials.append({'no_resolver': no, 'resolver': yes})
    result = {'schema': 'technitiumdns-rs.s03-recursion-availability-pairs.v1',
              'crate_tree': pin['crate_tree'], 'binary_sha256': sha(BINARY),
              'source_sha256': sha(SOURCE), 'policy_sha256': sha(policy),
              'policy_clients': ['127.0.0.1/32'],
              'upstream_configured': False,
              'existing_evidence_sha256': sha(EXISTING),
              'collector_sha256': sha(Path(__file__)),
              'trials': trials, 'pairs': pairs(trials),
              'review_status': 'pending independent review'}
    return result


def replay(output, resolver_run):
    record = json.loads((output / 'observations.json').read_text())
    existing = json.loads(EXISTING.read_text())
    pin = json.loads(PIN.read_text())
    if (record['crate_tree'] != pin['crate_tree']
            or record['binary_sha256'] != sha(BINARY)
            or record['source_sha256'] != sha(SOURCE)
            or record['policy_sha256'] != sha(output / 'allow.json')
            or record['policy_clients'] != ['127.0.0.1/32']
            or record['upstream_configured'] is not False
            or record['existing_evidence_sha256'] != sha(EXISTING)
            or record['collector_sha256'] != sha(Path(__file__))):
        raise ValueError('recursion availability replay identity differs')
    llvm = llvm_tools()
    for repetition, trial in enumerate(record['trials'], 1):
        for variant, raw, row in (
                ('no_resolver', output / f'no-resolver-{repetition}.profraw', trial['no_resolver']),
                ('resolver', resolver_run / f'allowed-{repetition}.profraw', trial['resolver'])):
            if sha(raw) != row['profile_sha256']:
                raise ValueError(f'{variant}: raw profile differs')
            mapped, export_sha = sites(raw, output, llvm)
            if mapped != row['sites'] or export_sha != row['export_sha256']:
                raise ValueError(f'{variant}: compiled occurrence replay differs')
        no, yes = trial['no_resolver'], trial['resolver']
        reference = existing['repetitions'][repetition - 1][2]
        if (no['case'] != 'S03-RECURSE-005' or no['variant'] != 'explicit-allow-no-resolver'
                or bytes.fromhex(no['response_hex']) != REFUSED
                or no['reply_source_ip'] != '127.0.0.1'
                or no['reply_source_port_matches_listener'] is not True
                or no['upstream_request_count'] is not None or no['exit_code'] != 0
                or yes['case'] != reference['case'] or yes['variant'] != reference['variant']
                or bytes.fromhex(yes['response_hex']) != ANSWER
                or yes['upstream_request_count'] != 1):
            raise ValueError('recursion availability application replay differs')
    if pairs(record['trials']) != record['pairs']:
        raise ValueError('recursion availability pairs replay differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--resolver-run', type=Path, required=True)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    if args.replay:
        output = args.replay.resolve()
        replay(output, args.resolver_run.resolve())
    else:
        output = Path(tempfile.mkdtemp(prefix='s03-recursion-availability.', dir=ROOT / '.reference'))
        result = collect(output, args.resolver_run.resolve())
        (output / 'observations.json').write_text(json.dumps(result, indent=2) + '\n')
    print(output / 'observations.json')


if __name__ == '__main__':
    main()
