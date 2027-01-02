#!/usr/bin/env python3
"""Measure Q045 destination and send decisions on a supplied current release build."""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/decision-coverage'))
sys.path.insert(0, str(ROOT / 'tools/reference'))

import s03_daemon_udp_destination as pinned
from runtime_source import validate_runtime_source

SOURCE = ROOT / 'crates/tdns-transport/src/udp_destination.rs'
INGRESS_SOURCE = ROOT / 'crates/tdns-transport/src/ingress.rs'
DAEMON_SOURCE = ROOT / 'crates/tdnsd/src/dns.rs'
TOOLCHAIN = 'nightly-2026-11-09'
FLAGS = '-C instrument-coverage -Z coverage-options=condition'
CASES = ('wildcard', 'concrete')
LEGACY_SCHEMA = 'technitiumdns-rs.s03-daemon-udp-destination-current.v1'
SCHEMA = 'technitiumdns-rs.s03-daemon-udp-destination-current.v2'
LEGACY_COLLECTOR_SHA256 = '647b92483a13c9c8389d1a20b058f358be353ea2efa8e978606ddfbfc5fb263a'
LEGACY_REPORT_SHA256 = 'bc15fce53d6201f2ef8a9ab22e5dd414948c2756282e25b4dfdfd731c964c789'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command):
    result = subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True)
    return result.stdout


def source_sites(source=None):
    text = (source or SOURCE.read_text()).splitlines()
    anchors = {
        'new': ('if bound.ip().is_unspecified() {', 'bound.ip().is_unspecified()', 'Destination3new'),
        'send': ('let sent = if self.bound.ip().is_unspecified() {',
                 'self.bound.ip().is_unspecified()', 'Destination4send'),
    }
    result = {}
    for name, (statement, expression, symbol) in anchors.items():
        found = [(number, line.index(expression) + 1)
                 for number, line in enumerate(text, 1) if line.strip() == statement]
        if len(found) != 1:
            raise ValueError(f'{name}: expected one current source anchor, found {len(found)}')
        result[name] = (*found[0], symbol)
    return result


def _section(lines, start, end, label):
    starts = [index for index, line in enumerate(lines) if line.startswith(start)]
    ends = [index for index, line in enumerate(lines) if line.startswith(end)]
    if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
        raise ValueError(f'{label}: expected unique source boundaries')
    return starts[0], ends[0], lines[starts[0]:ends[0]]


def source_flow(ingress=None, daemon=None):
    """Prove why the constructor's two release evaluations share one listener."""
    ingress = (ingress or INGRESS_SOURCE.read_text()).splitlines()
    daemon = (daemon or DAEMON_SOURCE.read_text()).splitlines()
    bind_start, _, bind = _section(
        ingress, 'pub async fn bind_dns(', '/// Transport that admitted', 'bind_dns')
    serve_start, _, serve = _section(
        ingress, 'pub(crate) async fn serve_datagrams<', 'fn canonical_peer(', 'serve_datagrams')
    if sum('Destination::new(' in line for line in ingress) != 2:
        raise ValueError('destination constructor call sites are incomplete or ambiguous')
    bind_calls = [(bind_start + index + 1, line.strip()) for index, line in enumerate(bind)
                  if 'Destination::new(' in line]
    serve_calls = [(serve_start + index + 1, line.strip()) for index, line in enumerate(serve)
                   if 'Destination::new(' in line]
    if len(bind_calls) != 1 or bind_calls[0][1] != 'Destination::new(&udp)?;':
        raise ValueError('bind_dns destination initialization call differs')
    if (len(serve_calls) != 1
            or serve_calls[0][1] != 'let destination = Destination::new(&socket)?;'):
        raise ValueError('serve_datagrams destination initialization call differs')
    if not any('Ok(udp) =>' in line for line in bind) or not any(
            'return Ok((tcp, udp));' in line for line in bind):
        raise ValueError('bind_dns no longer returns the initialized UDP socket')
    if not any('socket: UdpSocket,' in line for line in serve):
        raise ValueError('serve_datagrams no longer receives the UDP socket')

    bind_listener_start, _, bind_listener = _section(
        daemon, '        if let Some(addr) = self.dns {',
        '        if !self.proxy_rules.is_empty() {', 'DNS listener bind')
    bind_lines = [index for index, line in enumerate(bind_listener)
                  if 'bind_dns(addr).await?' in line]
    listener_lines = [index for index, line in enumerate(bind_listener)
                      if 'listeners.push(Listener::Dns(tcp, udp));' in line]
    if len(bind_lines) != 1 or len(listener_lines) != 1:
        raise ValueError('default DNS listener does not bind and retain one UDP socket')
    dispatch_start, _, dispatch = _section(
        daemon, '            Self::Dns(tcp, udp) => {',
        '            Self::Dot(tcp, identity) => {', 'DNS listener dispatch')
    udp_serves = [dispatch_start + index + 1 for index, line in enumerate(dispatch)
                  if 'serve_udp(udp, limits, handler, wait_for_shutdown(stop))' in line]
    if len(udp_serves) != 1:
        raise ValueError('DNS listener UDP socket is not dispatched exactly once')

    return {
        'transport_source_sha256': sha(INGRESS_SOURCE),
        'daemon_source_sha256': sha(DAEMON_SOURCE),
        'destination_constructor_call_sites': {
            'bind_dns': bind_calls[0][0],
            'serve_datagrams': serve_calls[0][0],
        },
        'dns_listener_flow': {
            'bind_dns': bind_listener_start + bind_lines[0] + 1,
            'listener_retains_udp': bind_listener_start + listener_lines[0] + 1,
            'serve_udp': udp_serves[0],
        },
        'constructor_evaluations_per_daemon': 2,
        'feature_note': 'default features exclude the separate cfg(feature = dnscrypt) listener',
    }


def inventory_identity(inventory, build=None):
    """Bind Q045 observations to the inventory produced by their exact build."""
    inventory = Path(inventory).resolve()
    try:
        relative = inventory.relative_to(ROOT).as_posix()
    except ValueError as error:
        raise ValueError('current destination inventory must be inside the repository') from error
    parts = Path(relative).parts
    if (len(parts) != 4 or parts[:2] != ('evidence', 's03')
            or not parts[2].startswith('current-refresh-') or parts[3] != 'inventory.json.gz'):
        raise ValueError('current destination inventory path is not a recorded S03 refresh')
    with gzip.open(inventory, 'rt', encoding='utf-8') as stream:
        record = json.load(stream)
    if (type(record) is not dict
            or record.get('schema') != 'technitiumdns-rs.s03-refresh-inventory.v1'):
        raise ValueError('current destination inventory schema differs')
    if build is not None:
        inventory_build = record.get('build')
        if type(build) is not dict or type(inventory_build) is not dict or inventory_build != build:
            raise ValueError('current destination inventory and release build provenance differ')
    return {'path': relative, 'sha256': sha(inventory)}


def recorded_inventory_identity(record, build):
    if type(record) is not dict:
        raise ValueError('current destination report is malformed')
    identity = record.get('inventory')
    if (type(identity) is not dict or set(identity) != {'path', 'sha256'}
            or type(identity.get('path')) is not str):
        raise ValueError('current destination inventory identity is malformed')
    path = Path(identity['path'])
    if path.is_absolute() or '..' in path.parts:
        raise ValueError('current destination inventory path is unsafe')
    actual = inventory_identity(ROOT / path, build)
    if actual != identity:
        raise ValueError('current destination inventory digest or provenance differs')
    return actual


def configure_collector(binary):
    pinned.BINARY = binary
    pinned.SITES = source_sites()
    return pinned.llvm_tools()


def verify_build(binary, build_path):
    build = json.loads(build_path.read_bytes())
    commit = build.get('source_commit')
    if type(commit) is not str or re.fullmatch(r'[0-9a-f]{40}', commit) is None:
        raise ValueError('current destination build source commit is malformed')
    validate_runtime_source(build.get('runtime_source'), ROOT, commit)
    if (sha(binary) != build.get('binary_sha256')
            or build.get('flags') != FLAGS
            or build.get('configuration') !=
            'Linux x86_64 default-feature optimized tdnsd; optional condition mapper; no pair or denominator credit'
            or not build.get('compiler', '').startswith(
                'rustc 1.102.0-nightly (5b7b37aef 2026-11-08)')
            or build.get('lock_sha256') != sha(ROOT / 'Cargo.lock')):
        raise ValueError('current destination binary or build settings differ')
    artifact_log = build_path.parent / 'artifacts.jsonl'
    retained = build.get('retained_sha256')
    if (type(retained) is not dict
            or retained.get('artifacts.jsonl') != sha(artifact_log)):
        raise ValueError('current destination Cargo artifact log differs')
    events = [json.loads(line) for line in artifact_log.read_text().splitlines()]
    artifacts = [row for row in events if row.get('reason') == 'compiler-artifact'
                 and row.get('manifest_path') == str(ROOT / 'crates/tdnsd/Cargo.toml')
                 and row.get('target', {}).get('name') == 'tdnsd'
                 and row.get('executable') == str(binary)]
    if (events[-1:] != [{'reason': 'build-finished', 'success': True}]
            or len(artifacts) != 1
            or artifacts[0].get('features') != []
            or artifacts[0].get('profile', {}).get('opt_level') != '3'
            or artifacts[0].get('fresh') is not False):
        raise ValueError('current destination daemon is not a fresh default-feature release build')
    fingerprints = list((build_path.parent / 'target/release/build/tdnsd').glob(
        '*/fingerprint/bin-tdnsd.json'))
    if (len(fingerprints) != 1
            or json.loads(fingerprints[0].read_bytes()).get('rustflags') != FLAGS.split()):
        raise ValueError('current destination daemon fingerprint flags differ')
    llvm = Path(run('rustc', f'+{TOOLCHAIN}', '--print', 'sysroot').strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    tools = {name: sha(llvm / name) for name in ('llvm-cov', 'llvm-profdata', 'llvm-readobj')}
    if build.get('llvm_sha256') != tools:
        raise ValueError('current destination LLVM toolchain differs')
    return build


def validate_namespace():
    if not sys.platform.startswith('linux'):
        raise ValueError('current release destination capture requires Linux packet information')
    interfaces = json.loads(run('ip', '-j', 'link'))
    if [row.get('ifname') for row in interfaces] != ['lo']:
        raise ValueError('capture requires a fresh loopback-only network namespace')
    run('ip', 'link', 'set', 'lo', 'up')
    namespace = os.readlink('/proc/self/ns/net')
    if re.fullmatch(r'net:\[[0-9]+\]', namespace) is None:
        raise ValueError('network namespace identity is unavailable')
    return namespace


def validate_pairs(trials):
    pairs = pinned.validate_pairs(trials)
    if (len(pairs) != 2
            or pairs[0]['verdict'] != 'observed twice per process; invocation attribution pending'
            or pairs[1]['verdict'] != 'eligible daemon release singleton pair; independent review pending'):
        raise ValueError('current destination pair scope or credit differs')
    flow = source_flow()
    if flow['constructor_evaluations_per_daemon'] != 2:
        raise ValueError('destination constructor invocation count differs')
    pairs[0]['verdict'] = 'eligible daemon release two-call-site pair; independent review pending'
    return pairs


def verify_observation(row, case, binary_sha256):
    expected_case = f'S03-UDP-DEST-DAEMON-{case.upper()}'
    expected_fields = {'case', 'application', 'response_hex', 'response_source_ip',
                       'response_source_port_matches_listener', 'exit_code', 'binary_sha256',
                       'profile_sha256', 'export_sha256', 'sites', 'stdout_sha256', 'stderr_sha256'}
    if type(row) is not dict or set(row) != expected_fields:
        raise ValueError(f'{case}: observation fields differ')
    response = bytes.fromhex(row['response_hex'])
    if (row['case'] != expected_case
            or row['application'] != 'REFUSED from 127.0.0.1 with matching ID and question'
            or type(row['exit_code']) is not int or row['exit_code'] != 0
            or row['binary_sha256'] != binary_sha256
            or row['response_source_ip'] != '127.0.0.1'
            or row['response_source_port_matches_listener'] is not True
            or len(response) != 30 or response[:4] != bytes.fromhex('53018105')
            or response[12:] != pinned.QUERY[12:]
            or not re.fullmatch(r'[0-9a-f]{64}', row['profile_sha256'])
            or not re.fullmatch(r'[0-9a-f]{64}', row['export_sha256'])):
        raise ValueError(f'{case}: DNS response or profile identity differs')


def replay_trials(record, binary, work, llvm):
    trials = []
    for repetition, trial in enumerate(record['repetitions'], 1):
        restored = []
        if len(trial) != len(CASES):
            raise ValueError('current destination repetition is incomplete')
        for case, observation in zip(CASES, trial, strict=True):
            raw = work / f'{case}-{repetition}.profraw'
            if sha(raw) != observation['profile_sha256']:
                raise ValueError(f'{case}: raw profile differs')
            verify_observation(observation, case, sha(binary))
            sites, export_sha = pinned.coverage(raw, binary, llvm, work)
            if sites != observation['sites'] or export_sha != observation['export_sha256']:
                raise ValueError(f'{case}: current release occurrence or branch counts differ')
            stdout = work / f'{case}-{repetition}.stdout'
            stderr = work / f'{case}-{repetition}.stderr'
            if (observation['stdout_sha256'] != sha(stdout)
                    or observation['stderr_sha256'] != sha(stderr)):
                raise ValueError(f'{case}: daemon process output differs')
            restored.append(observation)
        trials.append(restored)
    return trials


def verify_legacy_report(binary, build_path, work, legacy_path):
    if sha(legacy_path) != LEGACY_REPORT_SHA256:
        raise ValueError('legacy destination report changed before source attribution')
    record = json.loads(legacy_path.read_bytes())
    build = verify_build(binary, build_path)
    if (record.get('schema') != LEGACY_SCHEMA
            or record.get('collector_sha256') != LEGACY_COLLECTOR_SHA256
            or record.get('source_commit') != build['source_commit']
            or record.get('binary_sha256') != sha(binary)
            or record.get('build_json_sha256') != sha(build_path)
            or record.get('source_sha256') != sha(SOURCE)
            or record.get('helper_sha256') != sha(Path(pinned.__file__))
            or record.get('coverage_credit') != {
                'candidate_pairs': 2, 'independently_accepted_pairs': 0,
                'critical_denominator': None, 'release_coverage_percent': None}
            or record.get('review_status') != 'pending independent pair and source review'):
        raise ValueError('legacy destination report identity or credit differs')
    llvm = configure_collector(binary)
    if len(record.get('repetitions', [])) != 2:
        raise ValueError('legacy destination report requires two repetitions')
    trials = replay_trials(record, binary, work, llvm)
    if pinned.validate_pairs(trials) != record.get('pairs'):
        raise ValueError('legacy destination pair replay differs')
    return record, trials


def upgrade(binary, build_path, inventory, work, legacy_path, output):
    if output.exists():
        raise ValueError('preserve existing current destination attribution report')
    legacy, trials = verify_legacy_report(binary, build_path, work, legacy_path)
    legacy_relative = legacy_path.relative_to(ROOT).as_posix()
    record = dict(legacy)
    record.update({
        'schema': SCHEMA,
        'runtime_source': json.loads(build_path.read_bytes())['runtime_source'],
        'collector_sha256': sha(Path(__file__)),
        'source_flow': source_flow(),
        'inventory': inventory_identity(inventory, json.loads(build_path.read_bytes())),
        'parent_report': {'path': legacy_relative, 'sha256': sha(legacy_path)},
        'pairs': validate_pairs(trials),
    })
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2) + '\n')
    replay(binary, build_path, work, output)
    return record


def replay(binary, build_path, work, output):
    record = json.loads(output.read_bytes())
    build = verify_build(binary, build_path)
    llvm = configure_collector(binary)
    expected = {
        'schema': SCHEMA,
        'source_commit': build['source_commit'],
        'runtime_source': build['runtime_source'],
        'crate_tree': run('git', 'rev-parse', f"{build['source_commit']}:crates").strip(),
        'binary_sha256': sha(binary),
        'build_json_sha256': sha(build_path),
        'source_sha256': sha(SOURCE),
        'source_flow': source_flow(),
        'inventory': recorded_inventory_identity(record, build),
        'parent_report': record.get('parent_report'),
        'collector_sha256': sha(Path(__file__)),
        'helper_sha256': sha(Path(pinned.__file__)),
        'network_namespace': record.get('network_namespace'),
        'llvm_sha256': build['llvm_sha256'],
        'source_sites': {key: list(value) for key, value in pinned.SITES.items()},
        'configuration': 'Linux x86_64 default-feature optimized tdnsd; two isolated loopback repetitions',
        'coverage_credit': {'candidate_pairs': 2, 'independently_accepted_pairs': 0,
                            'critical_denominator': None, 'release_coverage_percent': None},
        'review_status': 'pending independent pair and source review',
    }
    expected_fields = set(expected) | {'repetitions', 'pairs'}
    if (set(record) != expected_fields
            or re.fullmatch(r'net:\[[0-9]+\]', str(record.get('network_namespace'))) is None
            or any(record.get(key) != value for key, value in expected.items())):
        raise ValueError('current destination report identity or credit differs')
    parent = record['parent_report']
    if parent is not None:
        if (type(parent) is not dict or set(parent) != {'path', 'sha256'}
                or type(parent['path']) is not str
                or type(parent['sha256']) is not str
                or re.fullmatch(r'[0-9a-f]{64}', parent['sha256']) is None):
            raise ValueError('current destination parent report is malformed')
        parent_path = Path(parent['path'])
        if (parent_path.is_absolute() or '..' in parent_path.parts
                or not parent_path.parts or parent_path.parts[0] != 'evidence'
                or sha(ROOT / parent_path) != parent['sha256']):
            raise ValueError('current destination parent report differs')
    if len(record.get('repetitions', [])) != 2:
        raise ValueError('current destination report requires two repetitions')
    trials = replay_trials(record, binary, work, llvm)
    if validate_pairs(trials) != record['pairs']:
        raise ValueError('current destination pair replay differs')
    return record


def capture(binary, build_path, inventory, work, output):
    if work.exists() or output.exists():
        raise ValueError('preserve existing current destination capture inputs')
    build = verify_build(binary, build_path)
    inventory = inventory_identity(inventory, build)
    namespace = validate_namespace()
    llvm = configure_collector(binary)
    work.mkdir(parents=True, mode=0o700)
    trials = []
    for repetition in (1, 2):
        trial = []
        for case in CASES:
            observation = pinned.observe(case, repetition, work, llvm)
            observation['stdout_sha256'] = sha(work / f'{case}-{repetition}.stdout')
            observation['stderr_sha256'] = sha(work / f'{case}-{repetition}.stderr')
            trial.append(observation)
        trials.append(trial)
    pairs = validate_pairs(trials)
    record = {
        'schema': SCHEMA,
        'source_commit': build['source_commit'],
        'runtime_source': build['runtime_source'],
        'crate_tree': run('git', 'rev-parse', f"{build['source_commit']}:crates").strip(),
        'binary_sha256': sha(binary),
        'build_json_sha256': sha(build_path),
        'source_sha256': sha(SOURCE),
        'source_flow': source_flow(),
        'inventory': inventory,
        'parent_report': None,
        'collector_sha256': sha(Path(__file__)),
        'helper_sha256': sha(Path(pinned.__file__)),
        'network_namespace': namespace,
        'llvm_sha256': build['llvm_sha256'],
        'source_sites': {key: list(value) for key, value in pinned.SITES.items()},
        'configuration': 'Linux x86_64 default-feature optimized tdnsd; two isolated loopback repetitions',
        'repetitions': trials,
        'pairs': pairs,
        'coverage_credit': {'candidate_pairs': len(pairs), 'independently_accepted_pairs': 0,
                            'critical_denominator': None, 'release_coverage_percent': None},
        'review_status': 'pending independent pair and source review',
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2) + '\n')
    replay(binary, build_path, work, output)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--inventory', type=Path,
                        help='required for capture/upgrade; inventory from the same current release build')
    parser.add_argument('--work', type=Path, required=True,
                        help='ignored profile/log directory (created for capture, read for replay)')
    parser.add_argument('--output', type=Path, required=True,
                        help='structured report path (created for capture/upgrade, read for replay)')
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--upgrade-from', type=Path,
                        help='source-attribute an existing v1 report without recapturing profiles')
    args = parser.parse_args()
    binary, build, work, output = (path.resolve() for path in
                                   (args.binary, args.build, args.work, args.output))
    try:
        if args.replay:
            if args.upgrade_from:
                parser.error('--replay and --upgrade-from are mutually exclusive')
            result = replay(binary, build, work, output)
        elif args.upgrade_from:
            if args.inventory is None:
                parser.error('--inventory is required with --upgrade-from')
            result = upgrade(binary, build, args.inventory.resolve(), work,
                             args.upgrade_from.resolve(), output)
        else:
            if args.inventory is None:
                parser.error('--inventory is required for capture')
            result = capture(binary, build, args.inventory.resolve(), work, output)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'Current S03 UDP destination evidence: {error}\n')
    print(json.dumps({'source_commit': result['source_commit'],
                      'binary_sha256': result['binary_sha256'],
                      'pairs': result['pairs'],
                      'coverage_credit': result['coverage_credit']}))


if __name__ == '__main__':
    main()
