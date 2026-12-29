#!/usr/bin/env python3
"""Replay native ECS-enabled routes with a zero source-prefix cap."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from committed_sources import source_digests
from compare_policy_lists import require
from compare_resolver_ecs_cap_zero_explicit import (
    validate_reference as validate_explicit_reference,
)
from compare_resolver_ecs_cap_zero_no_client import (
    validate_reference as validate_no_client_reference,
)
from compare_resolver_ecs_private import check_packet
from compare_resolver_ecs_wire import ecs_option
from replay_native_ecs_private import (
    capture_scenario, native_peer_query_without_do, require_isolated_namespace,
)


ROOT = Path(__file__).resolve().parents[2]
NO_CLIENT_INPUT = ROOT / 'evidence/s05/resolver-ecs-cap-zero-no-client-inputs.json'
NO_CLIENT_ORIGINAL = ROOT / 'evidence/s05/resolver-ecs-cap-zero-no-client-reference.json'
EXPLICIT_INPUT = ROOT / 'evidence/s05/resolver-ecs-cap-zero-explicit-inputs.json'
EXPLICIT_ORIGINAL = ROOT / 'evidence/s05/resolver-ecs-cap-zero-explicit-reference.json'
PRE_BATCH_SOURCES = (
    'tools/reference/capture_native_ecs_cap_zero.sh',
    'tools/reference/replay_native_ecs_cap_zero.py',
    'tools/reference/replay_native_ecs_private.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_ecs_cap_zero_explicit.py',
    'tools/reference/compare_resolver_ecs_cap_zero_no_client.py',
    'tools/reference/compare_resolver_ecs_private.py',
    'tools/reference/compare_resolver_ecs_cap_wire.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/compare_resolver_ecs.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-ecs-cap-zero-no-client-inputs.json',
    'evidence/s05/resolver-ecs-cap-zero-no-client-reference.json',
    'evidence/s05/resolver-ecs-cap-zero-explicit-inputs.json',
    'evidence/s05/resolver-ecs-cap-zero-explicit-reference.json',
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
SOURCES = PRE_BATCH_SOURCES + ('tools/reference/committed_sources.py',)
CONTROLS = (
    'changed client answer',
    'changed cap-zero upstream ECS',
    'changed cold client ECS echo',
    'changed warm client ECS scope',
    'added warm peer work',
    'changed no-client warm response',
    'changed committed source digest',
)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def report_path(path):
    path = Path(path)
    if path.is_absolute():
        path = path.resolve().relative_to(ROOT)
    return path.as_posix()


def load_inputs():
    no_client = json.loads(NO_CLIENT_INPUT.read_bytes())
    explicit = json.loads(EXPLICIT_INPUT.read_bytes())
    validate_no_client_reference(json.loads(NO_CLIENT_ORIGINAL.read_bytes()),
                                 require_current=False)
    validate_explicit_reference(json.loads(EXPLICIT_ORIGINAL.read_bytes()),
                                require_current=False)
    require(no_client['case'] == explicit['case'] == 'S05-ECS-001'
            and no_client['max_source'] == explicit['max_source'] == 0
            and no_client['scenarios'][0]['client_ecs'] is None
            and explicit['scenarios'][0]['client_ecs'] == {
                'address': '198.51.100.8', 'source': 24},
            'zero-cap frozen input profile changed')
    return no_client, explicit


def wire_record(raw):
    exchanges = raw['exchanges']
    require(len(exchanges) == 2 and len(exchanges[0]['peers']) == 1
            and not exchanges[1]['peers'],
            'native zero-cap peer trace shape changed')
    peer = exchanges[0]['peers'][0]
    query = bytes.fromhex(peer['query_hex'])
    reply = bytes.fromhex(peer['response_hex'])
    require(len(query) >= 12 and len(reply) >= 12 and query[:2] == reply[:2],
            'native zero-cap peer ID correlation changed')
    return {
        'client_queries': [row['query_hex'] for row in exchanges],
        'client_replies': [row['reply_hex'] for row in exchanges],
        'peer': {'query_hex': (b'\0\0' + query[2:]).hex(),
                 'response_hex': (b'\0\0' + reply[2:]).hex(),
                 'source_ip': peer['source_ip']},
    }


def expected_client_options(scenario):
    ecs = scenario['client_ecs']
    if ecs is None:
        return [None, None], [None, None], ['', ''], b''
    address = ipaddress.ip_address(ecs['address'])
    source = ecs['source']
    network = ipaddress.ip_network((address, source), strict=False)
    typed = {'family': 1 if address.version == 4 else 2,
             'source': source, 'scope': 0, 'address': str(network.network_address)}
    option = ecs_option(address, source, 0)
    text = f'{network.network_address}/{source}'
    return [text, text], [typed, typed], [option.hex(), option.hex()], option


def validate_wire(wire, spec, scenario, *, expected_do=True):
    _texts, _typed, _client_hex, client_option = expected_client_options(scenario)
    for offset, (query, reply) in enumerate(zip(
            wire['client_queries'], wire['client_replies'], strict=True)):
        ident = spec['first_id'] + offset
        check_packet(query, spec, ident=ident, response=False,
                     option=client_option, label='native zero-cap client query')
        check_packet(reply, spec, ident=ident, response=True,
                     option=client_option, label='native zero-cap client reply')
    peer = wire['peer']
    require(peer['source_ip'] == '127.0.0.1',
            'native zero-cap peer source changed')
    peer_option = (ecs_option(ipaddress.ip_address('0.0.0.0'), 0, 0)
                   if scenario['client_ecs'] is not None else b'')
    check_packet(native_peer_query_without_do(peer['query_hex'], spec,
                                              expected_do=expected_do),
                 spec, ident=0, response=False, option=peer_option,
                 label='native zero-cap peer query')
    check_packet(peer['response_hex'], spec, ident=0, response=True,
                 option=peer_option, label='native zero-cap peer response')


def validate_row(row, wire, spec, scenario, *, expected_do=True):
    texts, typed, client_hex, _client_option = expected_client_options(scenario)
    client_ecs = scenario['client_ecs']
    query_text = (None if client_ecs is None else
                  f"{client_ecs['address']}/{client_ecs['source']}")
    peer_ecs = ('0.0.0.0/0' if client_ecs is not None else None)
    peer_option_hex = (ecs_option(ipaddress.ip_address('0.0.0.0'), 0, 0).hex()
                       if client_ecs is not None else '')
    require(row['scenario'] == scenario['name']
            and row['client_sources'] == scenario['client_sources']
            and row['client_query_ecs'] == query_text,
            f"{scenario['name']}: client input differs")
    require(row['peer_query_ecs'] == peer_ecs
            and row['peer_response_ecs'] == peer_ecs
            and row['peer_query_opt_data_hex'] == peer_option_hex
            and row['peer_response_opt_data_hex'] == peer_option_hex,
            f"{scenario['name']}: upstream ECS differs")
    require(row['client_response_ecs'] == texts
            and row['client_response_ecs_typed'] == typed
            and row['client_response_opt_data_hex'] == client_hex,
            f"{scenario['name']}: client ECS echo differs")
    require(row['peer_requests'] == [1, 0]
            and row['late_peer_request'] is False
            and row['peer_observer_control'] is True,
            f"{scenario['name']}: cold/warm peer work differs")
    require(row['answer'] == spec['answer']
            and row['client_rcodes'] == [0, 0]
            and row['client_flags'] == [0x8180, 0x8180]
            and row['answer_ttls'] == [spec['ttl'], spec['ttl']]
            and row['cache_record_observed'] is False,
            f"{scenario['name']}: client answer or TTL differs")
    validate_wire(wire, spec, scenario, expected_do=expected_do)


def rust_summary(row):
    return {key: row[key] for key in (
        'client_query_ecs', 'peer_query_ecs', 'peer_response_ecs',
        'client_response_ecs', 'peer_requests', 'late_peer_request',
        'answer', 'answer_ttls', 'cache_record_observed')}


def reference_comparison(result, inputs):
    no_client, explicit = inputs
    no_client_original = json.loads(NO_CLIENT_ORIGINAL.read_bytes())['comparison']
    explicit_original = json.loads(EXPLICIT_ORIGINAL.read_bytes())['comparison']
    return {
        'no_client': {'original': no_client_original,
                      'rust': rust_summary(result['no_client'])},
        'explicit_client': {'original': explicit_original,
                            'rust': rust_summary(result['explicit_client'])},
        'configured_max_source': {'original': [no_client['max_source'],
                                               explicit['max_source']],
                                  'rust': [no_client['max_source'],
                                           explicit['max_source']]},
    }


def validate_candidate(result, inputs, *, expected_do=True):
    no_client, explicit = inputs
    validate_row(result['no_client'], result['no_client_wire'], no_client,
                 no_client['scenarios'][0], expected_do=expected_do)
    validate_row(result['explicit_client'], result['explicit_client_wire'], explicit,
                 explicit['scenarios'][0], expected_do=expected_do)


def check_committed_sources():
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    source = {path: sha(ROOT / path) for path in SOURCES}
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'native ECS cap-zero replay sources have uncommitted changes')
    committed = source_digests(ROOT, commit, SOURCES)
    for path, digest in source.items():
        require(committed[path] == digest,
                f'native ECS cap-zero source not committed: {path}')
    return commit, source


def provenance(binary, inputs):
    commit, source = check_committed_sources()
    no_client, explicit = inputs
    return {
        'source_commit': commit,
        'source_sha256': source,
        'daemon_executable_sha256': sha(binary),
        'rustc_version': subprocess.check_output(
            ['rustc', '+1.99.1', '--version'], text=True).strip(),
        'no_client_input_sha256': sha(NO_CLIENT_INPUT),
        'no_client_original_sha256': sha(NO_CLIENT_ORIGINAL),
        'explicit_input_sha256': sha(EXPLICIT_INPUT),
        'explicit_original_sha256': sha(EXPLICIT_ORIGINAL),
        'configured_max_sources': [no_client['max_source'], explicit['max_source']],
    }


def validate_provenance(build, *, require_current=True):
    commit = build['source_commit']
    require(len(commit) == 40 and bytes.fromhex(commit)
            and build['rustc_version'].startswith('rustc 1.99.1 ')
            and len(build['daemon_executable_sha256']) == 64
            and bytes.fromhex(build['daemon_executable_sha256'])
            and build['no_client_input_sha256'] == sha(NO_CLIENT_INPUT)
            and build['no_client_original_sha256'] == sha(NO_CLIENT_ORIGINAL)
            and build['explicit_input_sha256'] == sha(EXPLICIT_INPUT)
            and build['explicit_original_sha256'] == sha(EXPLICIT_ORIGINAL)
            and build['configured_max_sources'] == [0, 0]
            and (set(build['source_sha256']) == set(SOURCES)
                 or not require_current and set(build['source_sha256']) == set(PRE_BATCH_SOURCES))
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False, capture_output=True).returncode == 0,
            'native ECS cap-zero source or binary identity changed')
    committed = source_digests(ROOT, commit, build['source_sha256'])
    for path, digest in build['source_sha256'].items():
        require(committed[path] == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'native ECS cap-zero committed source changed: {path}')


def negative_controls(report, inputs, *, expected_do, require_current):
    def reject(label, reason, mutate):
        broken = copy.deepcopy(report['result'])
        mutate(broken)
        try:
            validate_candidate(broken, inputs, expected_do=expected_do)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'native ECS cap-zero control accepted: {label}')

    reject(CONTROLS[0], 'client answer or TTL differs',
           lambda bad: bad['explicit_client'].__setitem__('answer', '192.0.2.99'))
    reject(CONTROLS[1], 'upstream ECS differs',
           lambda bad: bad['explicit_client'].__setitem__('peer_query_ecs', None))
    reject(CONTROLS[2], 'client ECS echo differs',
           lambda bad: bad['explicit_client']['client_response_ecs'].__setitem__(
               0, '0.0.0.0/0'))
    reject(CONTROLS[3], 'client ECS echo differs',
           lambda bad: bad['explicit_client']['client_response_ecs_typed'][1].__setitem__(
               'scope', 24))
    reject(CONTROLS[4], 'cold/warm peer work differs',
           lambda bad: bad['explicit_client']['peer_requests'].__setitem__(1, 1))
    reject(CONTROLS[5], 'client ECS echo differs',
           lambda bad: bad['no_client']['client_response_ecs'].__setitem__(1, '0.0.0.0/0'))

    broken = copy.deepcopy(report['provenance'])
    broken['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        validate_provenance(broken, require_current=require_current)
    except ValueError as error:
        require('committed source changed' in str(error),
                f'{CONTROLS[6]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'native ECS cap-zero control accepted: {CONTROLS[6]}')


def validate_report(report, *, require_current=True, expected_do=None):
    _validate_report(report, load_inputs(), require_current=require_current, expected_do=expected_do)


def _validate_report(report, inputs, *, require_current, expected_do):
    """Use one verified input pair for the observation and every rejection control."""
    if expected_do is None:
        expected_do = require_current
    require(report['case'] == 'S05-ECS-001'
            and report['path'] == '--resolver-config/udp'
            and len(report['process_ids']) == 2
            and all(type(pid) is int and pid > 0 for pid in report['process_ids'])
            and len(set(report['process_ids'])) == 2
            and report['controls_rejected'] == list(CONTROLS),
            'native ECS cap-zero process or control identity changed')
    validate_provenance(report['provenance'], require_current=require_current)
    validate_candidate(report['result'], inputs, expected_do=expected_do)
    require(report['reference_comparison'] == reference_comparison(report['result'], inputs),
            'native ECS cap-zero original comparison changed')
    negative_controls(report, inputs, expected_do=expected_do, require_current=require_current)


def compare_pair(first, second):
    ids = first['process_ids'] + second['process_ids']
    require(len(set(ids)) == 4, 'native ECS cap-zero process reused across captures')
    require(first['provenance']['daemon_executable_sha256']
            == second['provenance']['daemon_executable_sha256'],
            'native ECS cap-zero daemon digest differs across captures')
    left = {key: value for key, value in first.items() if key != 'process_ids'}
    right = {key: value for key, value in second.items() if key != 'process_ids'}
    require(left == right, 'native ECS cap-zero independent observations differ')


def compare_independent(first_path, second_path, *, require_current=True, expected_do=None):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    inputs = load_inputs()
    for report in (first, second):
        _validate_report(report, inputs, require_current=require_current, expected_do=expected_do)
    compare_pair(first, second)
    pair_controls = []
    for label, reason, mutate in (
            ('reused daemon process', 'native ECS cap-zero process reused',
             lambda bad: bad['process_ids'].__setitem__(0, first['process_ids'][0])),
            ('changed daemon digest', 'native ECS cap-zero daemon digest differs',
             lambda bad: bad['provenance'].__setitem__('daemon_executable_sha256', '0' * 64))):
        broken = copy.deepcopy(second)
        mutate(broken)
        try:
            compare_pair(first, broken)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
            pair_controls.append(label)
        else:
            raise ValueError(f'native ECS cap-zero pair control accepted: {label}')
    return {
        'case': first['case'],
        'source_commit': first['provenance']['source_commit'],
        'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
        'first_report': report_path(first_path),
        'first_sha256': sha(first_path),
        'second_report': report_path(second_path),
        'second_sha256': sha(second_path),
        'process_ids': first['process_ids'] + second['process_ids'],
        'controls_rejected': first['controls_rejected'],
        'pair_controls_rejected': pair_controls,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', nargs='?', type=Path)
    parser.add_argument('--check-sources', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--compare', nargs=2, type=Path, metavar=('FIRST', 'SECOND'))
    args = parser.parse_args()
    if args.check_sources:
        require(args.daemon is None and args.report is None and args.compare is None,
                'source check does not start daemon')
        print(check_committed_sources()[0])
        return
    if args.report:
        require(args.daemon is None and args.compare is None,
                'offline report check has no daemon')
        validate_report(json.loads(args.report.read_bytes()))
        print('Native ECS cap-zero daemon evidence verified offline.')
        return
    if args.compare:
        require(args.daemon is None, 'offline comparison has no daemon')
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    require(args.daemon is not None, 'supply daemon executable')
    require(Path.cwd().resolve() == ROOT, 'capture repository root')
    require_isolated_namespace()
    binary = args.daemon.resolve()
    require(binary.is_file(), 'native ECS cap-zero daemon executable missing')
    inputs = load_inputs()
    no_client, explicit = inputs
    root = ROOT / '.reference/native-ecs-cap-zero-runs'
    root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=root))
    try:
        no_scenario = no_client['scenarios'][0]
        no_result, no_raw = capture_scenario(no_client, no_scenario, folder)
        explicit_scenario = explicit['scenarios'][0]
        explicit_result, explicit_raw = capture_scenario(explicit, explicit_scenario, folder)
        result = {
            'no_client': no_result,
            'no_client_wire': wire_record(no_raw),
            'explicit_client': explicit_result,
            'explicit_client_wire': wire_record(explicit_raw),
        }
        report = {
            'case': 'S05-ECS-001',
            'path': '--resolver-config/udp',
            'provenance': provenance(binary, inputs),
            'process_ids': [no_raw['process'], explicit_raw['process']],
            'result': result,
            'reference_comparison': reference_comparison(result, inputs),
            'controls_rejected': list(CONTROLS),
        }
        (folder / 'no-client-raw.json').write_text(json.dumps(no_raw, indent=2) + '\n')
        (folder / 'explicit-client-raw.json').write_text(json.dumps(explicit_raw, indent=2) + '\n')
        (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
        validate_report(report)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
