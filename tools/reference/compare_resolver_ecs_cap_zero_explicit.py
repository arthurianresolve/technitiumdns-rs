#!/usr/bin/env python3
"""Compare pinned-server explicit ECS under a zero source cap in two processes."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess

from compare_policy_lists import require
from compare_resolver_ecs_cap_zero_no_client import normalize
from compare_resolver_ecs_private import check_header, check_packet, read_trial
from compare_resolver_ecs_wire import ecs_option


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-ecs-cap-zero-explicit-inputs.json'
SOURCES = (
    'tools/reference/capture_resolver_ecs_cap_zero_explicit.sh',
    'tools/reference/compare_resolver_ecs_cap_zero_explicit.py',
    'tools/reference/ResolverEcsPrivate/ResolverEcsPrivate.csproj',
    'tools/reference/ResolverEcsPrivate/Program.cs',
    'tools/reference/compare_resolver_ecs_private.py',
    'tools/reference/compare_resolver_ecs_cap_zero_no_client.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-ecs-cap-zero-explicit-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
CONTROLS = (
    'changed client A answer',
    'changed cold client ECS source',
    'changed warm client ECS scope',
    'removed peer source-zero ECS',
    'added warm peer work',
    'changed direct cache ECS metadata',
    'changed loaded assembly digest',
    'reused process',
    'changed committed source digest',
)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def spec():
    raw = INPUT.read_bytes()
    inputs = json.loads(raw)
    require(inputs == {
        'case': 'S05-ECS-001',
        'name': 'ecs-cap-zero-explicit.lab.example.com',
        'answer': '192.0.2.83', 'ttl': 60, 'udp_limit': 1232,
        'first_id': 32420, 'max_source': 0, 'observation_ms': 80,
        'bouncy_castle_sha256': 'ef92fc661e8d7ba8ec4d39a7cdfcdba41f14cb327f0d24fe79d0b5bb428899b5',
        'scenarios': [{'name': 'zero_cap_explicit_client_ecs',
                       'client_sources': ['127.0.0.31', '127.0.0.32'],
                       'client_ecs': {'address': '198.51.100.8', 'source': 24}}],
    }, 'zero-cap explicit-client frozen input changed')
    return inputs, raw


def check_trial(header, row, inputs, *, normalized=False):
    scenario, = inputs['scenarios']
    check_header(header, scenario, inputs, ROOT)
    require(row['case'] == inputs['case'] and row['scenario'] == scenario['name']
            and len(row['exchanges']) == 2 and row['late_peer_request'] is False,
            'zero-cap explicit-client trial shape or late peer work changed')
    require([exchange['peer_requests'] for exchange in row['exchanges']] == [1, 0]
            and len(row['peers']) == 1,
            'zero-cap explicit-client cold/warm peer work changed')
    client_ecs = ecs_option(ipaddress.ip_address('198.51.100.8'), 24, 0)
    source_zero = ecs_option(ipaddress.ip_address('0.0.0.0'), 0, 0)
    for offset, exchange in enumerate(row['exchanges']):
        require(exchange['source'] == scenario['client_sources'][offset],
                'zero-cap explicit-client bound source changed')
        ident = inputs['first_id'] + offset
        check_packet(exchange['query_hex'], inputs, ident=ident,
                     response=False, option=client_ecs,
                     label='zero-cap explicit-client query')
        check_packet(exchange['response_hex'], inputs, ident=ident,
                     response=True, option=source_zero if offset == 0 else client_ecs,
                     label='zero-cap explicit-client reply')
    peer, = row['peers']
    if normalized:
        require(peer['requester'] == '127.0.0.1:*',
                'zero-cap explicit-client normalized peer source changed')
    else:
        host, port = peer['requester'].rsplit(':', 1)
        require(host == '127.0.0.1' and port.isdecimal()
                and 1 <= int(port) <= 65535,
                'zero-cap explicit-client peer source changed')
    peer_id = check_packet(peer['query_hex'], inputs,
                           ident=0 if normalized else None,
                           response=False, option=source_zero,
                           label='zero-cap explicit-client peer query')
    check_packet(peer['response_hex'], inputs, ident=peer_id,
                 response=True, option=source_zero,
                 label='zero-cap explicit-client peer reply')
    cache = [{'type': 1, 'address': inputs['answer'], 'ttl': inputs['ttl'],
              'tag_type': 'DnsServerCore.Dns.ResourceRecords.CacheRecordInfo',
              'ecs_property_present': True, 'ecs': '0.0.0.0/0'}]
    require(row['cache_records'] == cache,
            'zero-cap explicit-client direct cache ECS metadata changed')
    return {'scenario': scenario['name'],
            'client_sources': scenario['client_sources'],
            'client_query_ecs': '198.51.100.0/24',
            'peer_query_ecs': '0.0.0.0/0',
            'peer_response_ecs': '0.0.0.0/0',
            'client_response_ecs': ['0.0.0.0/0', '198.51.100.0/24 scope 0'],
            'peer_requests': [1, 0], 'late_peer_request': False,
            'answer': inputs['answer'], 'cache_records': cache}


def compare(first, second, inputs):
    left, first_row = first
    right, second_row = second
    require(type(left['process']) is int and type(right['process']) is int
            and left['process'] > 0 and right['process'] > 0
            and left['process'] != right['process'],
            'zero-cap explicit-client capture reused process')
    one = check_trial(left, first_row, inputs)
    two = check_trial(right, second_row, inputs)
    require(one == two, 'zero-cap explicit-client independent typed results differ')
    require({key: value for key, value in left.items() if key != 'process'}
            == {key: value for key, value in right.items() if key != 'process'},
            'zero-cap explicit-client process provenance differs')
    normalized_first = normalize(first_row)
    normalized_second = normalize(second_row)
    require(normalized_first == normalized_second,
            'zero-cap explicit-client independent packets differ')
    require(check_trial(left, normalized_first, inputs, normalized=True) == one,
            'zero-cap explicit-client normalized typed result differs')
    return {'provenance': left, 'trial': normalized_first,
            'comparison': one,
            'process_ids': [left['process'], right['process']],
            'normalization': {'peer_dns_id': 'zero after verifying query-response equality',
                              'peer_udp_source_port': 'replace valid 127.0.0.1 port with *'}}


def validate_build(build, *, require_current=True):
    commit = build['source_commit']
    require(len(commit) == 40 and bytes.fromhex(commit)
            and set(build['source_sha256']) == set(SOURCES)
            and build['input_sha256'] == sha(INPUT)
            and len(build['runner_dll_sha256']) == 64
            and bytes.fromhex(build['runner_dll_sha256'])
            and build['dotnet_sdk'] == '10.0.405'
            and build['technitium_library_commit'] == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and build['dns_server_commit'] == '9c16176002f17d88a255180d2668169411dc39e7'
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False, capture_output=True).returncode == 0,
            'zero-cap explicit-client source or runner identity changed')
    for source, expected in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{source}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == expected
                and (not require_current or sha(ROOT / source) == expected),
                f'zero-cap explicit-client committed source changed: {source}')


def validate_reference(report, *, require_current=True):
    inputs, raw = spec()
    validate_build(report['build'], require_current=require_current)
    require(report['case'] == inputs['case']
            and report['input_sha256'] == hashlib.sha256(raw).hexdigest()
            and report['controls_rejected'] == list(CONTROLS)
            and len(report['process_ids']) == 2
            and len(set(report['process_ids'])) == 2,
            'zero-cap explicit-client report identity or process observation changed')
    scenario, = inputs['scenarios']
    check_header(report['provenance'], scenario, inputs, ROOT)
    require(report['provenance']['process'] == report['process_ids'][0]
            and check_trial(report['provenance'], report['trial'], inputs,
                            normalized=True) == report['comparison'],
            'zero-cap explicit-client normalized report differs')


def negative_controls(first, second, inputs, build):
    def reject(label, reason, changed):
        try:
            compare(first, changed, inputs)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'zero-cap explicit-client control accepted: {label}')

    bad = copy.deepcopy(second)
    wire = bad[1]['exchanges'][1]['response_hex']
    require(wire.count('c0000253') == 1, 'client A control missing answer')
    bad[1]['exchanges'][1]['response_hex'] = wire.replace('c0000253', 'c0000263')
    reject(CONTROLS[0], 'client reply A answer changed', bad)

    source_zero = ecs_option(ipaddress.ip_address('0.0.0.0'), 0, 0).hex()
    client_ecs = ecs_option(ipaddress.ip_address('198.51.100.8'), 24, 0).hex()
    bad = copy.deepcopy(second)
    wire = bad[1]['exchanges'][0]['response_hex']
    original_option = '0008' + source_zero
    changed_option = '000b' + client_ecs
    require(wire.count(original_option) == 1, 'cold ECS control missing option')
    bad[1]['exchanges'][0]['response_hex'] = wire.replace(original_option, changed_option)
    reject(CONTROLS[1], 'client reply ECS option changed', bad)

    bad = copy.deepcopy(second)
    wire = bad[1]['exchanges'][1]['response_hex']
    require(wire.count(client_ecs) == 1, 'warm ECS control missing option')
    changed = ecs_option(ipaddress.ip_address('198.51.100.8'), 24, 24).hex()
    bad[1]['exchanges'][1]['response_hex'] = wire.replace(client_ecs, changed)
    reject(CONTROLS[2], 'client reply ECS option changed', bad)

    bad = copy.deepcopy(second)
    wire = bytes.fromhex(bad[1]['peers'][0]['query_hex'])
    require(wire.endswith(bytes.fromhex(source_zero)), 'peer ECS control missing option')
    bad[1]['peers'][0]['query_hex'] = (wire[:-(len(bytes.fromhex(source_zero)) + 2)]
                                         + b'\0\0').hex()
    reject(CONTROLS[3], 'peer query ECS option changed', bad)

    bad = copy.deepcopy(second)
    bad[1]['exchanges'][1]['peer_requests'] = 1
    reject(CONTROLS[4], 'cold/warm peer work changed', bad)

    bad = copy.deepcopy(second)
    bad[1]['cache_records'][0]['ecs'] = None
    reject(CONTROLS[5], 'direct cache ECS metadata changed', bad)

    bad = copy.deepcopy(second)
    bad[0]['assemblies'][0]['sha256'] = '0' * 64
    reject(CONTROLS[6], 'loaded assembly digest changed', bad)

    bad = copy.deepcopy(second)
    bad[0]['process'] = first[0]['process']
    reject(CONTROLS[7], 'capture reused process', bad)

    bad = copy.deepcopy(build)
    bad['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        validate_build(bad)
    except ValueError as error:
        require('committed source changed' in str(error),
                f'{CONTROLS[8]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'zero-cap explicit-client control accepted: {CONTROLS[8]}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', nargs='?', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.report:
        require(args.run is None, 'offline validation does not start a capture')
        validate_reference(json.loads(args.report.read_bytes()))
        print('Pinned original explicit-client zero-cap report verified offline.')
        return
    require(args.run is not None, 'supply a captured run or --report')
    inputs, raw = spec()
    build = json.loads((args.run / 'source-provenance.json').read_bytes())
    require(build['runner_dll_sha256'] == sha(args.run / 'bin/ResolverEcsPrivate.dll'),
            'zero-cap explicit-client executed runner DLL digest differs')
    first = read_trial(args.run / 'a/reference.jsonl')
    second = read_trial(args.run / 'b/reference.jsonl')
    result = compare(first, second, inputs)
    negative_controls(first, second, inputs, build)
    result.update(case=inputs['case'], input_sha256=hashlib.sha256(raw).hexdigest(),
                  controls_rejected=list(CONTROLS), build=build)
    validate_reference(result)
    output = args.run / 'comparison.json'
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(output)


if __name__ == '__main__':
    main()
