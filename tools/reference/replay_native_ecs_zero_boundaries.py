#!/usr/bin/env python3
"""Replay explicit 0NET ECS and zero-cap readiness against a native daemon."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from compare_policy_lists import require
from compare_resolver_ecs_cap_zero_no_client import validate_reference as validate_cap0_original
from compare_resolver_ecs_explicit_zero_net import validate_reference as validate_0net_original
from compare_resolver_ecs_private import check_packet
from compare_resolver_ecs_wire import ecs_option
from replay_native_ecs_private import (
    capture_scenario, native_peer_query_without_do, require_isolated_namespace,
)


ROOT = Path(__file__).resolve().parents[2]
INPUT_0NET = ROOT / 'evidence/s05/resolver-ecs-explicit-zero-net-inputs.json'
ORIGINAL_0NET = ROOT / 'evidence/s05/resolver-ecs-explicit-zero-net-reference.json'
INPUT_CAP0 = ROOT / 'evidence/s05/resolver-ecs-cap-zero-no-client-inputs.json'
ORIGINAL_CAP0 = ROOT / 'evidence/s05/resolver-ecs-cap-zero-no-client-reference.json'
SOURCES = (
    'tools/reference/capture_native_ecs_zero_boundaries.sh',
    'tools/reference/replay_native_ecs_zero_boundaries.py',
    'tools/reference/replay_native_ecs_private.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_ecs_cap_zero_no_client.py',
    'tools/reference/compare_resolver_ecs_explicit_zero_net.py',
    'tools/reference/compare_resolver_ecs_private.py',
    'tools/reference/compare_resolver_ecs_cap_wire.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/compare_resolver_ecs.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-ecs-explicit-zero-net-inputs.json',
    'evidence/s05/resolver-ecs-explicit-zero-net-reference.json',
    'evidence/s05/resolver-ecs-cap-zero-no-client-inputs.json',
    'evidence/s05/resolver-ecs-cap-zero-no-client-reference.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/child.rs',
    'crates/tdns-resolver/src/backend/diagnostics.rs',
    'crates/tdns-resolver/src/backend/udp.rs',
    'crates/tdns-resolver/src/config.rs',
    'crates/tdns-resolver/src/lib.rs',
    'crates/tdns-resolver/src/reply.rs',
    'crates/tdns-cache/src/ecs_cache.rs',
    'crates/tdns-cache/src/lib.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/main.rs',
    'crates/tdns-wire/src/datagram.rs',
    'crates/tdns-wire/src/datagram/ecs_wire.rs',
    'crates/tdns-wire/src/datagram/policy.rs',
    'Cargo.toml',
    'Cargo.lock',
    'crates/tdns-cache/Cargo.toml',
    'crates/tdns-resolver/Cargo.toml',
    'crates/tdns-wire/Cargo.toml',
    'crates/tdnsd/Cargo.toml',
)
CONTROLS = (
    'changed client A answer',
    'changed warm client ECS scope',
    'added peer query ECS',
    'added warm peer work',
    'removed zero-cap rejection',
    'changed committed source digest',
)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_inputs():
    explicit = json.loads(INPUT_0NET.read_bytes())
    cap = json.loads(INPUT_CAP0.read_bytes())
    validate_0net_original(json.loads(ORIGINAL_0NET.read_bytes()),
                           require_current=False)
    validate_cap0_original(json.loads(ORIGINAL_CAP0.read_bytes()),
                           require_current=False)
    require(explicit['case'] == cap['case'] == 'S05-ECS-001'
            and explicit['client_address'] == '0.1.2.3'
            and explicit['client_source'] == 8
            and explicit['max_source'] == 24
            and cap['max_source'] == 0
            and cap['scenarios'][0]['client_ecs'] is None,
            'zero-boundary frozen input profile changed')
    return explicit, cap


def scenario(explicit):
    return {'name': 'explicit_zero_net',
            'client_sources': ['127.0.0.31', '127.0.0.31'],
            'client_ecs': {'address': explicit['client_address'],
                           'source': explicit['client_source']}}


def normalized_peer(raw):
    query = bytes.fromhex(raw['query_hex'])
    reply = bytes.fromhex(raw['response_hex'])
    require(len(query) >= 12 and len(reply) >= 12 and query[:2] == reply[:2],
            'native zero-boundary peer ID correlation changed')
    return {'query_hex': (b'\0\0' + query[2:]).hex(),
            'response_hex': (b'\0\0' + reply[2:]).hex(),
            'source_ip': raw['source_ip']}


def wire_record(raw):
    exchanges = raw['exchanges']
    require(len(exchanges) == 2 and len(exchanges[0]['peers']) == 1
            and not exchanges[1]['peers'],
            'native zero-boundary peer trace shape changed')
    return {'client_queries': [row['query_hex'] for row in exchanges],
            'client_replies': [row['reply_hex'] for row in exchanges],
            'peer': normalized_peer(exchanges[0]['peers'][0])}


def capture_cap0(daemon_path, cap, folder):
    config = folder / 'zero-cap-resolver.json'
    config.write_text(json.dumps({
        'views': [{'clients': '0.0.0.0/0',
                   'default': {'mode': 'udp', 'address': '127.0.0.11:53011',
                               'source': '127.0.0.1', 'validate': False, 'ecs': True}}],
        'limits': {'max_ecs_v4': cap['max_source'], 'max_ecs_v6': 56},
    }))
    command = [str(daemon_path), '--admin-listen', '127.0.0.1:0',
               '--dns-listen', '127.0.0.1:0', '--resolver-config', str(config)]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True) as process:
        try:
            stdout, stderr = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate()
        raw = {'process': process.pid, 'exit_code': process.returncode,
               'stdout': stdout, 'stderr': stderr}
    (folder / 'zero-cap-startup.json').write_text(json.dumps(raw, indent=2) + '\n')
    return raw


def normalized_cap0(raw):
    return {'exit_code': raw['exit_code'],
            'admin_readiness_observed': 'admin listening on ' in raw['stdout'],
            'dns_readiness_observed': 'DNS listening on ' in raw['stdout'],
            'stderr': raw['stderr']}


def validate_wire(wire, explicit, *, expected_do=True):
    address = ipaddress.ip_address(explicit['client_address'])
    client_option = ecs_option(address, explicit['client_source'], 0)
    for offset, (query, reply) in enumerate(zip(
            wire['client_queries'], wire['client_replies'], strict=True)):
        ident = explicit['first_id'] + offset
        check_packet(query, explicit, ident=ident, response=False,
                     option=client_option, label='native zero-boundary client query')
        check_packet(reply, explicit, ident=ident, response=True,
                     option=client_option, label='native zero-boundary client reply')
    peer = wire['peer']
    require(peer['source_ip'] == '127.0.0.1',
            'native zero-boundary peer source changed')
    check_packet(native_peer_query_without_do(peer['query_hex'], explicit,
                                              expected_do=expected_do),
                 explicit, ident=0, response=False,
                 option=b'', label='native zero-boundary peer query')
    check_packet(peer['response_hex'], explicit, ident=0, response=True,
                 option=b'', label='native zero-boundary peer reply')


def validate_explicit(result, explicit, *, expected_do=True):
    row, wire = result['explicit_0net'], result['wire']
    source = explicit['client_source']
    network = str(ipaddress.ip_network(
        (ipaddress.ip_address(explicit['client_address']), source), strict=False).network_address)
    client_option = ecs_option(ipaddress.ip_address(network), source, 0).hex()
    expected_ecs = {'family': 1, 'source': source, 'scope': 0, 'address': network}
    require(row['scenario'] == 'explicit_zero_net'
            and row['client_sources'] == ['127.0.0.31', '127.0.0.31']
            and row['client_query_ecs'] == f"{explicit['client_address']}/{source}"
            and row['peer_query_ecs'] is None
            and row['peer_response_ecs'] is None
            and row['peer_query_opt_data_hex'] == ''
            and row['peer_response_opt_data_hex'] == '',
            'native zero-boundary peer ECS or client input changed')
    require(row['client_response_ecs'] == [f'{network}/{source}'] * 2
            and row['client_response_ecs_typed'] == [expected_ecs] * 2
            and row['client_response_opt_data_hex'] == [client_option] * 2,
            'native zero-boundary client ECS scope changed')
    require(row['peer_requests'] == [1, 0]
            and row['late_peer_request'] is False
            and row['peer_observer_control'] is True,
            'native zero-boundary peer work changed')
    require(row['answer'] == explicit['answer']
            and row['client_rcodes'] == [0, 0]
            and row['client_flags'] == [0x8180, 0x8180]
            and row['answer_ttls'] == [explicit['ttl']] * 2
            and row['cache_record_observed'] is False,
            'native zero-boundary answer, TTL or cache observer changed')
    validate_wire(wire, explicit, expected_do=expected_do)


def validate_candidate(result, explicit, *, expected_do=True):
    validate_explicit(result, explicit, expected_do=expected_do)
    cap0 = result['cap0']
    require(cap0 == {'exit_code': 1,
                     'admin_readiness_observed': False,
                     'dns_readiness_observed': False,
                     'stderr': 'tdnsd: native ECS requires positive source caps\n'},
            'native zero-cap pre-readiness rejection changed')


def reference_comparison(result, original):
    row = result['explicit_0net']
    observed = original['comparison']
    return {
        'peer_ecs': {'original': {'source': observed['upstream']['source'],
                                  'scope': observed['upstream']['scope']},
                     'rust': row['peer_query_ecs']},
        'client_scope': {'original': [observed['cold']['scope'], observed['warm']['scope']],
                         'rust': [ecs['scope'] for ecs in row['client_response_ecs_typed']]},
        'peer_requests': {'original': [observed['peer_requests'], 0],
                          'rust': row['peer_requests']},
        'direct_cache_metadata': {'original': observed['cache'],
                                  'rust': 'unobserved in daemon replay'},
        'cap0': {'original': 'accepted no-client-ECS default-forwarder setting',
                 'rust': 'rejected before admin and DNS readiness'},
    }


def provenance(binary):
    commit, source = check_committed_sources()
    return {'source_commit': commit, 'source_sha256': source,
            'daemon_executable_sha256': sha(binary),
            'rustc_version': subprocess.check_output(
                ['rustc', '+1.99.1', '--version'], text=True).strip(),
            'explicit_input_sha256': sha(INPUT_0NET),
            'explicit_original_sha256': sha(ORIGINAL_0NET),
            'cap_input_sha256': sha(INPUT_CAP0),
            'cap_original_sha256': sha(ORIGINAL_CAP0)}


def check_committed_sources():
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    source = {path: sha(ROOT / path) for path in SOURCES}
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'native zero-boundary replay source has uncommitted changes')
    for path, digest in source.items():
        blob = subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT)
        require(hashlib.sha256(blob).hexdigest() == digest,
                f'native zero-boundary source not committed: {path}')
    return commit, source


def validate_provenance(build, *, require_current=True):
    commit = build['source_commit']
    require(len(commit) == 40 and bytes.fromhex(commit)
            and build['rustc_version'].startswith('rustc 1.99.1 ')
            and len(build['daemon_executable_sha256']) == 64
            and bytes.fromhex(build['daemon_executable_sha256'])
            and build['explicit_input_sha256'] == sha(INPUT_0NET)
            and build['explicit_original_sha256'] == sha(ORIGINAL_0NET)
            and build['cap_input_sha256'] == sha(INPUT_CAP0)
            and build['cap_original_sha256'] == sha(ORIGINAL_CAP0)
            and set(build['source_sha256']) == set(SOURCES)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False, capture_output=True).returncode == 0,
            'native zero-boundary source or binary identity changed')
    for path, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'native zero-boundary committed source changed: {path}')


def negative_controls(report, explicit, *, expected_do=True):
    def reject(label, reason, mutation):
        broken = copy.deepcopy(report)
        mutation(broken)
        try:
            validate_candidate(broken['result'], explicit, expected_do=expected_do)
        except ValueError as error:
            require(reason in str(error),
                    f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'native zero-boundary control accepted: {label}')

    answer = ipaddress.ip_address(explicit['answer']).packed.hex()
    def change_answer(broken):
        wire = broken['result']['wire']['client_replies'][1]
        require(wire.count(answer) == 1, 'native zero-boundary A control missing answer')
        broken['result']['wire']['client_replies'][1] = wire.replace(answer, 'c0000263')
    reject(CONTROLS[0], 'client reply A answer changed', change_answer)

    client_option = ecs_option(ipaddress.ip_address(explicit['client_address']), 8, 0).hex()
    changed_option = ecs_option(ipaddress.ip_address(explicit['client_address']), 8, 8).hex()
    def change_client_scope(broken):
        wire = broken['result']['wire']['client_replies'][1]
        require(wire.count(client_option) == 1, 'native zero-boundary ECS control missing option')
        broken['result']['wire']['client_replies'][1] = wire.replace(client_option, changed_option)
    reject(CONTROLS[1], 'client reply ECS option changed', change_client_scope)

    def add_peer_ecs(broken):
        wire = bytes.fromhex(broken['result']['wire']['peer']['query_hex'])
        require(wire[-2:] == b'\0\0', 'native zero-boundary peer control missing empty OPT')
        option = ecs_option(ipaddress.ip_address('0.0.0.0'), 8, 0)
        broken['result']['wire']['peer']['query_hex'] = (
            wire[:-2] + len(option).to_bytes(2, 'big') + option).hex()
    reject(CONTROLS[2], 'peer query ECS option changed', add_peer_ecs)

    reject(CONTROLS[3], 'peer work changed',
           lambda broken: broken['result']['explicit_0net']['peer_requests'].__setitem__(1, 1))
    reject(CONTROLS[4], 'pre-readiness rejection changed',
           lambda broken: broken['result']['cap0'].__setitem__('admin_readiness_observed', True))

    broken = copy.deepcopy(report['provenance'])
    broken['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        validate_provenance(broken)
    except ValueError as error:
        require('committed source changed' in str(error),
                f'{CONTROLS[5]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'native zero-boundary control accepted: {CONTROLS[5]}')


def validate_report(report, *, require_current=True, expected_do=None):
    if expected_do is None:
        expected_do = require_current
    explicit, _cap = load_inputs()
    require(report['case'] == 'S05-ECS-001'
            and report['path'] == '--resolver-config/udp'
            and len(report['process_ids']) == 2
            and all(type(pid) is int and pid > 0 for pid in report['process_ids'])
            and len(set(report['process_ids'])) == 2
            and report['controls_rejected'] == list(CONTROLS),
            'native zero-boundary process or control identity changed')
    validate_provenance(report['provenance'], require_current=require_current)
    validate_candidate(report['result'], explicit, expected_do=expected_do)
    original = json.loads(ORIGINAL_0NET.read_bytes())
    require(report['reference_comparison'] == reference_comparison(report['result'], original),
            'native zero-boundary original comparison changed')
    negative_controls(report, explicit, expected_do=expected_do)


def compare_independent(first_path, second_path, *, require_current=True, expected_do=None):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate_report(first, require_current=require_current, expected_do=expected_do)
    validate_report(second, require_current=require_current, expected_do=expected_do)
    compare_pair(first, second)

    pair_controls = []
    for label, reason, change in (
            ('reused process across captures', 'process reused across captures',
             lambda report: report['process_ids'].__setitem__(0, first['process_ids'][0])),
            ('changed daemon digest across captures', 'daemon digest differs',
             lambda report: report['provenance'].__setitem__(
                 'daemon_executable_sha256', '0' * 64))):
        bad = copy.deepcopy(second)
        change(bad)
        try:
            compare_pair(first, bad)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
            pair_controls.append(label)
        else:
            raise ValueError(f'native zero-boundary pair control accepted: {label}')
    ids = first['process_ids'] + second['process_ids']
    return {'case': first['case'],
            'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'first_report': str(first_path), 'first_sha256': sha(first_path),
            'second_report': str(second_path), 'second_sha256': sha(second_path),
            'process_ids': ids, 'controls_rejected': first['controls_rejected'],
            'pair_controls_rejected': pair_controls}


def compare_pair(first, second):
    ids = first['process_ids'] + second['process_ids']
    require(len(set(ids)) == 4, 'native zero-boundary process reused across captures')
    require(first['provenance']['daemon_executable_sha256']
            == second['provenance']['daemon_executable_sha256'],
            'native zero-boundary daemon digest differs across captures')
    one = {key: value for key, value in first.items() if key != 'process_ids'}
    two = {key: value for key, value in second.items() if key != 'process_ids'}
    require(one == two, 'native zero-boundary independent normalized observations differ')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', nargs='?', type=Path)
    parser.add_argument('--check-sources', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--historical-report', type=Path)
    parser.add_argument('--compare', nargs=2, type=Path, metavar=('FIRST', 'SECOND'))
    args = parser.parse_args()
    if args.check_sources:
        require(args.daemon is None and args.report is None
                and args.historical_report is None and args.compare is None,
                'source check does not start a daemon')
        print(check_committed_sources()[0])
        return
    if args.report:
        require(args.daemon is None and args.historical_report is None
                and args.compare is None, 'offline report has no daemon')
        validate_report(json.loads(args.report.read_bytes()))
        print('Native zero-boundary daemon evidence verified offline.')
        return
    if args.historical_report:
        require(args.daemon is None and args.compare is None,
                'historical report check has no daemon')
        validate_report(json.loads(args.historical_report.read_bytes()),
                        require_current=False)
        print('Historical native zero-boundary source blobs verified offline.')
        return
    if args.compare:
        require(args.daemon is None, 'offline comparison has no daemon')
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    require(args.daemon is not None, 'supply a daemon executable')
    require(Path.cwd().resolve() == ROOT, 'capture from repository root')
    require_isolated_namespace()
    binary = (ROOT / args.daemon).resolve()
    require(binary.is_file(), 'native zero-boundary daemon executable missing')
    explicit, cap = load_inputs()
    run_root = ROOT / '.reference/native-ecs-zero-boundary-runs'
    run_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=run_root))
    try:
        result, raw = capture_scenario(explicit, scenario(explicit), folder)
        wire = wire_record(raw)
        cap_raw = capture_cap0(binary, cap, folder)
        (folder / 'explicit-raw.json').write_text(json.dumps(raw, indent=2) + '\n')
        report = {'case': explicit['case'], 'path': '--resolver-config/udp',
                  'provenance': provenance(binary),
                  'process_ids': [raw['process'], cap_raw['process']],
                  'result': {'explicit_0net': result, 'wire': wire,
                             'cap0': normalized_cap0(cap_raw)},
                  'reference_comparison': None,
                  'controls_rejected': list(CONTROLS)}
        report['reference_comparison'] = reference_comparison(
            report['result'], json.loads(ORIGINAL_0NET.read_bytes()))
        (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
        validate_report(report)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
