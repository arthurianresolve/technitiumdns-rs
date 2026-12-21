#!/usr/bin/env python3
"""Replay inferred ECS from benchmarking-range sockets on the native daemon."""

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
from compare_resolver_ecs_benchmark_source import validate_reference as validate_original
from compare_resolver_ecs_private import check_packet
from replay_native_ecs_private import (
    capture_scenario, native_peer_query_without_do, require_isolated_namespace,
)


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-ecs-benchmark-source-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-ecs-benchmark-source-reference.json'
SOURCES = (
    'tools/reference/capture_native_ecs_benchmark_source.sh',
    'tools/reference/replay_native_ecs_benchmark_source.py',
    'tools/reference/replay_native_ecs_private.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_ecs_benchmark_source.py',
    'tools/reference/compare_resolver_ecs_private.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-ecs-benchmark-source-inputs.json',
    'evidence/s05/resolver-ecs-benchmark-source-reference.json',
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
    'added peer query ECS',
    'added disjoint peer work',
    'added client response ECS',
    'changed committed source digest',
)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def wire_record(raw):
    exchanges = raw['exchanges']
    require(len(exchanges) == 3
            and [len(exchange['peers']) for exchange in exchanges] == [1, 0, 0],
            'native benchmark-source peer trace shape changed')
    peer = exchanges[0]['peers'][0]
    query = bytes.fromhex(peer['query_hex'])
    response = bytes.fromhex(peer['response_hex'])
    require(len(query) >= 12 and len(response) >= 12
            and query[:2] == response[:2],
            'native benchmark-source peer DNS ID correlation changed')
    return {'client_queries': [exchange['query_hex'] for exchange in exchanges],
            'client_replies': [exchange['reply_hex'] for exchange in exchanges],
            'peer': {'query_hex': (b'\0\0' + query[2:]).hex(),
                     'response_hex': (b'\0\0' + response[2:]).hex(),
                     'source_ip': peer['source_ip']}}


def load_inputs():
    inputs = json.loads(INPUT.read_bytes())
    require(inputs['case'] == 'S05-ECS-001'
            and inputs['name'] == 'ecs-benchmark-source.lab.example.com'
            and inputs['answer'] == '192.0.2.84'
            and inputs['ttl'] == 60 and inputs['max_source'] == 24
            and inputs['first_id'] == 32440
            and inputs['scenarios'] == [{
                'name': 'benchmark_socket_no_client_ecs',
                'client_sources': ['198.18.0.31', '198.18.0.32', '198.19.0.33'],
                'client_ecs': None,
            }], 'benchmark-source frozen input profile changed')
    original = json.loads(ORIGINAL.read_bytes())
    validate_original(original)
    require(original['case'] == inputs['case']
            and original['input_sha256'] == sha(INPUT),
            'benchmark-source original report or input identity changed')
    return inputs, original


def check_committed_sources():
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'native benchmark-source replay has uncommitted sources')
    digests = {name: sha(ROOT / name) for name in SOURCES}
    for name, digest in digests.items():
        blob = subprocess.run(['git', 'show', f'{commit}:{name}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest,
                f'native benchmark-source replay source not committed: {name}')
    return commit, digests


def provenance(binary):
    commit, digests = check_committed_sources()
    return {'source_commit': commit, 'source_sha256': digests,
            'daemon_executable_sha256': sha(binary),
            'rustc_version': subprocess.check_output(
                ['rustc', '+1.99.1', '--version'], text=True).strip(),
            'input_sha256': sha(INPUT), 'original_sha256': sha(ORIGINAL)}


def validate_provenance(build, *, require_current=True):
    commit = build['source_commit']
    require(len(commit) == 40 and bytes.fromhex(commit)
            and set(build['source_sha256']) == set(SOURCES)
            and build['rustc_version'].startswith('rustc 1.99.1 ')
            and len(build['daemon_executable_sha256']) == 64
            and bytes.fromhex(build['daemon_executable_sha256'])
            and build['input_sha256'] == sha(INPUT)
            and build['original_sha256'] == sha(ORIGINAL)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False, capture_output=True).returncode == 0,
            'native benchmark-source source or binary identity changed')
    for name, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{name}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / name) == digest),
                f'native benchmark-source committed source changed: {name}')


def validate_wire(wire, inputs, *, expected_do=True):
    require(len(wire['client_queries']) == len(wire['client_replies']) == 3,
            'native benchmark-source client packet count changed')
    for offset, (request, response) in enumerate(zip(
            wire['client_queries'], wire['client_replies'], strict=True)):
        ident = inputs['first_id'] + offset
        check_packet(request, inputs, ident=ident, response=False, option=b'',
                     label='native benchmark-source client query')
        check_packet(response, inputs, ident=ident, response=True, option=b'',
                     label='native benchmark-source client reply')
    peer = wire['peer']
    require(peer['source_ip'] == '127.0.0.1',
            'native benchmark-source peer socket source changed')
    check_packet(native_peer_query_without_do(peer['query_hex'], inputs,
                                              expected_do=expected_do),
                 inputs, ident=0, response=False, option=b'',
                 label='native benchmark-source peer query')
    check_packet(peer['response_hex'], inputs, ident=0, response=True, option=b'',
                 label='native benchmark-source peer reply')


def validate_candidate(result, inputs, *, expected_do=True):
    row, wire = result['scenario'], result['wire']
    require(row['scenario'] == 'benchmark_socket_no_client_ecs'
            and row['client_sources'] == ['198.18.0.31', '198.18.0.32', '198.19.0.33']
            and row['client_query_ecs'] is None
            and row['peer_query_ecs'] is None
            and row['peer_response_ecs'] is None
            and row['peer_query_opt_data_hex'] == ''
            and row['peer_response_opt_data_hex'] == ''
            and row['client_response_ecs'] == [None, None, None]
            and row['client_response_ecs_typed'] == [None, None, None]
            and row['client_response_opt_data_hex'] == ['', '', ''],
            'native benchmark-source ECS option changed')
    require(row['peer_requests'] == [1, 0, 0]
            and row['late_peer_request'] is False
            and row['peer_observer_control'] is True,
            'native benchmark-source peer work changed')
    require(row['answer'] == inputs['answer']
            and row['client_rcodes'] == [0, 0, 0]
            and row['client_flags'] == [0x8180, 0x8180, 0x8180]
            and row['answer_ttls'] == [inputs['ttl']] * 3
            and row['cache_record_observed'] is False,
            'native benchmark-source answer, TTL or cache observation changed')
    validate_wire(wire, inputs, expected_do=expected_do)


def reference_comparison(result, original):
    row = result['scenario']
    observed = original['comparison']
    return {'peer_query_ecs': {'original': observed['peer_query_ecs'],
                               'rust': [row['peer_query_ecs']]},
            'peer_response_ecs': {'original': observed['peer_response_ecs'],
                                  'rust': [row['peer_response_ecs']]},
            'client_response_ecs': {'original': observed['client_response_ecs'],
                                    'rust': row['client_response_ecs']},
            'peer_requests': {'original': observed['peer_requests'],
                              'rust': row['peer_requests']},
            'direct_cache_metadata': {'original': observed['cache_records'],
                                      'rust': 'unobserved in daemon replay'}}


def negative_controls(report, inputs, *, expected_do=True):
    def reject(label, reason, change):
        bad = copy.deepcopy(report)
        change(bad)
        try:
            validate_candidate(bad['result'], inputs, expected_do=expected_do)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'native benchmark-source control accepted: {label}')

    answer = ipaddress.ip_address(inputs['answer']).packed.hex()
    def change_answer(bad):
        wire = bad['result']['wire']['client_replies'][1]
        require(wire.count(answer) == 1, 'native benchmark-source A control missing answer')
        bad['result']['wire']['client_replies'][1] = wire.replace(answer, 'c0000263')
    reject(CONTROLS[0], 'client reply A answer changed', change_answer)

    def add_peer_ecs(bad):
        wire = bytes.fromhex(bad['result']['wire']['peer']['query_hex'])
        require(wire[-2:] == b'\0\0', 'native benchmark-source peer control missing empty OPT')
        bad['result']['wire']['peer']['query_hex'] = (
            wire[:-2] + b'\0\x08' + b'\0\x08\0\x04\0\x01\0\0').hex()
    reject(CONTROLS[1], 'peer query ECS option changed', add_peer_ecs)

    reject(CONTROLS[2], 'peer work changed',
           lambda bad: bad['result']['scenario']['peer_requests'].__setitem__(2, 1))

    def add_client_ecs(bad):
        wire = bytes.fromhex(bad['result']['wire']['client_replies'][1])
        require(wire[-2:] == b'\0\0', 'native benchmark-source client control missing empty OPT')
        bad['result']['wire']['client_replies'][1] = (
            wire[:-2] + b'\0\x08' + b'\0\x08\0\x04\0\x01\0\0').hex()
    reject(CONTROLS[3], 'client reply ECS option changed', add_client_ecs)

    bad = copy.deepcopy(report['provenance'])
    bad['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        validate_provenance(bad)
    except ValueError as error:
        require('committed source changed' in str(error),
                f'{CONTROLS[4]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'native benchmark-source control accepted: {CONTROLS[4]}')


def validate_report(report, *, require_current=True, expected_do=None):
    if expected_do is None:
        expected_do = require_current
    inputs, original = load_inputs()
    require(report['case'] == inputs['case']
            and report['path'] == '--resolver-config/udp'
            and len(report['process_ids']) == 1
            and type(report['process_ids'][0]) is int
            and report['process_ids'][0] > 0
            and report['controls_rejected'] == list(CONTROLS),
            'native benchmark-source report process or control identity changed')
    validate_provenance(report['provenance'], require_current=require_current)
    validate_candidate(report['result'], inputs, expected_do=expected_do)
    require(report['reference_comparison'] == reference_comparison(report['result'], original),
            'native benchmark-source original comparison changed')
    negative_controls(report, inputs, expected_do=expected_do)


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
            raise ValueError(f'native benchmark-source pair control accepted: {label}')
    return {'case': first['case'],
            'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'first_sha256': sha(first_path), 'second_sha256': sha(second_path),
            'process_ids': first['process_ids'] + second['process_ids'],
            'controls_rejected': first['controls_rejected'],
            'pair_controls_rejected': pair_controls}


def compare_pair(first, second):
    require(first['process_ids'][0] != second['process_ids'][0],
            'native benchmark-source process reused across captures')
    require(first['provenance']['daemon_executable_sha256']
            == second['provenance']['daemon_executable_sha256'],
            'native benchmark-source daemon digest differs across captures')
    one = {key: value for key, value in first.items() if key != 'process_ids'}
    two = {key: value for key, value in second.items() if key != 'process_ids'}
    require(one == two, 'native benchmark-source normalized outcomes differ')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', nargs='?', type=Path)
    parser.add_argument('--check-sources', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--compare', nargs=2, type=Path, metavar=('FIRST', 'SECOND'))
    args = parser.parse_args()
    if args.check_sources:
        require(args.daemon is None and args.report is None and args.compare is None,
                'source check does not start a daemon')
        print(check_committed_sources()[0])
        return
    if args.report:
        require(args.daemon is None and args.compare is None,
                'offline validation does not start a daemon')
        validate_report(json.loads(args.report.read_bytes()))
        print('Native benchmark-source daemon report verified offline.')
        return
    if args.compare:
        require(args.daemon is None, 'offline comparison does not start a daemon')
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    require(args.daemon is not None, 'supply a daemon executable')
    require(Path.cwd().resolve() == ROOT, 'capture from repository root')
    require_isolated_namespace()
    binary = (ROOT / args.daemon).resolve()
    require(binary.is_file(), 'native benchmark-source daemon executable missing')
    inputs, original = load_inputs()
    run_root = ROOT / '.reference/native-ecs-benchmark-source-runs'
    run_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=run_root))
    try:
        result, raw = capture_scenario(inputs, inputs['scenarios'][0], folder)
        wire = wire_record(raw)
        (folder / 'raw.json').write_text(json.dumps(raw, indent=2) + '\n')
        report = {'case': inputs['case'], 'path': '--resolver-config/udp',
                  'provenance': provenance(binary),
                  'process_ids': [raw['process']],
                  'result': {'scenario': result, 'wire': wire},
                  'reference_comparison': None,
                  'controls_rejected': list(CONTROLS)}
        report['reference_comparison'] = reference_comparison(report['result'], original)
        (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
        validate_report(report)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
