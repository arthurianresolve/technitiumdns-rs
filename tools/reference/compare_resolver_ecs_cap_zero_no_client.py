#!/usr/bin/env python3
"""Compare pinned-daemon zero-cap, no-client-ECS packets in two processes."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess

from compare_policy_lists import require
from compare_resolver_ecs_private import check_header, check_packet, read_trial
from compare_resolver_ecs_wire import ecs_option


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-ecs-cap-zero-no-client-inputs.json'
SOURCES = (
    'tools/reference/capture_resolver_ecs_cap_zero_no_client.sh',
    'tools/reference/compare_resolver_ecs_cap_zero_no_client.py',
    'tools/reference/ResolverEcsPrivate/ResolverEcsPrivate.csproj',
    'tools/reference/ResolverEcsPrivate/Program.cs',
    'tools/reference/compare_resolver_ecs_private.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-ecs-cap-zero-no-client-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
CONTROLS = (
    'changed client A answer',
    'added peer query ECS',
    'added warm peer work',
    'changed direct cache ECS metadata',
    'changed configured maximum',
    'changed loaded assembly digest',
    'reused process',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def spec():
    raw = INPUT.read_bytes()
    inputs = json.loads(raw)
    require(inputs == {
        'case': 'S05-ECS-001',
        'name': 'ecs-cap-zero-no-client.lab.example.com',
        'answer': '192.0.2.82', 'ttl': 60, 'udp_limit': 1232,
        'first_id': 32400, 'max_source': 0, 'observation_ms': 80,
        'bouncy_castle_sha256': 'ef92fc661e8d7ba8ec4d39a7cdfcdba41f14cb327f0d24fe79d0b5bb428899b5',
        'scenarios': [{'name': 'zero_cap_no_client_ecs',
                       'client_sources': ['127.0.0.31', '127.0.0.32'],
                       'client_ecs': None}],
    }, 'zero-cap no-client ECS input profile changed')
    return inputs, raw


def check_trial(header, row, inputs, *, normalized=False):
    scenario, = inputs['scenarios']
    check_header(header, scenario, inputs, ROOT)
    require(row['case'] == inputs['case'] and row['scenario'] == scenario['name']
            and len(row['exchanges']) == 2 and row['late_peer_request'] is False,
            'zero-cap no-client trial shape or late peer work changed')
    require([exchange['peer_requests'] for exchange in row['exchanges']] == [1, 0]
            and len(row['peers']) == 1,
            'zero-cap no-client cold/warm peer work changed')
    for offset, exchange in enumerate(row['exchanges']):
        require(exchange['source'] == scenario['client_sources'][offset],
                'zero-cap no-client bound client source changed')
        ident = inputs['first_id'] + offset
        check_packet(exchange['query_hex'], inputs, ident=ident,
                     response=False, option=b'', label='zero-cap client query')
        check_packet(exchange['response_hex'], inputs, ident=ident,
                     response=True, option=b'', label='zero-cap client reply')
    peer, = row['peers']
    if normalized:
        require(peer['requester'] == '127.0.0.1:*',
                'zero-cap normalized peer source changed')
    else:
        address, port = peer['requester'].rsplit(':', 1)
        require(address == '127.0.0.1' and port.isdecimal() and 1 <= int(port) <= 65535,
                'zero-cap peer source changed')
    peer_id = check_packet(peer['query_hex'], inputs, ident=0 if normalized else None,
                           response=False, option=b'', label='zero-cap peer query')
    check_packet(peer['response_hex'], inputs, ident=peer_id,
                 response=True, option=b'', label='zero-cap peer reply')
    expected_cache = [{
        'type': 1, 'address': inputs['answer'], 'ttl': inputs['ttl'],
        'tag_type': 'DnsServerCore.Dns.ResourceRecords.CacheRecordInfo',
        'ecs_property_present': True, 'ecs': None,
    }]
    require(row['cache_records'] == expected_cache,
            'zero-cap no-client direct cache ECS metadata changed')
    return {'scenario': scenario['name'], 'client_sources': scenario['client_sources'],
            'client_ecs': None, 'peer_ecs': None, 'client_response_ecs': [None, None],
            'peer_requests': [1, 0], 'late_peer_request': False,
            'answer': inputs['answer'], 'cache_records': expected_cache}


def normalize(row):
    result = copy.deepcopy(row)
    peer, = result['peers']
    for field in ('query_hex', 'response_hex'):
        peer[field] = '0000' + peer[field][4:]
    peer['requester'] = '127.0.0.1:*'
    return result


def compare(first, second, inputs):
    first_header, first_row = first
    second_header, second_row = second
    require(type(first_header['process']) is int and type(second_header['process']) is int
            and first_header['process'] > 0 and second_header['process'] > 0
            and first_header['process'] != second_header['process'],
            'zero-cap no-client capture reused process')
    one = check_trial(first_header, first_row, inputs)
    two = check_trial(second_header, second_row, inputs)
    require(one == two, 'zero-cap no-client independent typed results differ')
    require({key: value for key, value in first_header.items() if key != 'process'}
            == {key: value for key, value in second_header.items() if key != 'process'},
            'zero-cap no-client process provenance differs')
    left = normalize(first_row)
    right = normalize(second_row)
    require(left == right, 'zero-cap no-client independent packets differ')
    check_trial(first_header, left, inputs, normalized=True)
    return {'provenance': first_header,
            'trial': left, 'comparison': one,
            'process_ids': [first_header['process'], second_header['process']],
            'normalization': {'peer_dns_id': 'zero after verifying query-response equality',
                              'peer_udp_source_port': 'replace valid 127.0.0.1 port with *'}}


def negative_controls(first, second, inputs):
    def reject(label, reason, changed):
        try:
            compare(first, changed, inputs)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'zero-cap negative control accepted: {label}')

    bad = copy.deepcopy(second)
    wire = bad[1]['exchanges'][1]['response_hex']
    require(wire.count('c0000252') == 1, 'zero-cap A control missing answer')
    bad[1]['exchanges'][1]['response_hex'] = wire.replace('c0000252', 'c0000263')
    reject(CONTROLS[0], 'client reply A answer changed', bad)

    bad = copy.deepcopy(second)
    wire = bad[1]['peers'][0]['query_hex']
    require(wire.endswith('00002904d0000000000000'), 'zero-cap peer control missing empty OPT')
    option = ecs_option(ipaddress.ip_address('0.0.0.0'), 0, 0)
    bad[1]['peers'][0]['query_hex'] = (bytes.fromhex(wire)[:-2]
                                      + len(option).to_bytes(2, 'big') + option).hex()
    reject(CONTROLS[1], 'peer query ECS option changed', bad)

    bad = copy.deepcopy(second)
    bad[1]['exchanges'][1]['peer_requests'] = 1
    reject(CONTROLS[2], 'cold/warm peer work changed', bad)

    bad = copy.deepcopy(second)
    bad[1]['cache_records'][0]['ecs'] = '0.0.0.0/0'
    reject(CONTROLS[3], 'direct cache ECS metadata changed', bad)

    bad = copy.deepcopy(second)
    bad[0]['max_source'] = 1
    reject(CONTROLS[4], 'capture identity or observer changed', bad)

    bad = copy.deepcopy(second)
    bad[0]['assemblies'][0]['sha256'] = '0' * 64
    reject(CONTROLS[5], 'loaded assembly digest changed', bad)

    bad = copy.deepcopy(second)
    bad[0]['process'] = first[0]['process']
    reject(CONTROLS[6], 'reused process', bad)


def validate_build(build, *, require_current=True):
    commit = build['source_commit']
    require(len(commit) == 40 and bytes.fromhex(commit)
            and set(build['source_sha256']) == set(SOURCES)
            and len(build['runner_dll_sha256']) == 64
            and bytes.fromhex(build['runner_dll_sha256'])
            and build['dotnet_sdk'] == '10.0.405'
            and build['technitium_library_commit'] == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and build['dns_server_commit'] == '9c16176002f17d88a255180d2668169411dc39e7'
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False, capture_output=True).returncode == 0,
            'zero-cap runner source, upstream or DLL identity changed')
    for path, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'zero-cap committed source changed: {path}')


def validate_reference(report, *, require_current=True):
    inputs, raw = spec()
    validate_build(report['build'], require_current=require_current)
    require(report['case'] == inputs['case']
            and report['input_sha256'] == hashlib.sha256(raw).hexdigest()
            and report['controls_rejected'] == list(CONTROLS)
            and len(report['process_ids']) == 2
            and len(set(report['process_ids'])) == 2,
            'zero-cap report identity or process observation changed')
    scenario, = inputs['scenarios']
    check_header(report['provenance'], scenario, inputs, ROOT)
    require(report['provenance']['process'] == report['process_ids'][0],
            'zero-cap normalized provenance process changed')
    require(check_trial(report['provenance'], report['trial'], inputs,
                        normalized=True) == report['comparison'],
            'zero-cap normalized report differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', nargs='?', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.report:
        require(args.run is None, 'offline validation does not start a capture')
        validate_reference(json.loads(args.report.read_bytes()))
        print('Committed original zero-cap no-client ECS report verified offline.')
        return
    require(args.run is not None, 'supply a captured run or --report')
    inputs, raw = spec()
    first = read_trial(args.run / 'a' / 'reference.jsonl')
    second = read_trial(args.run / 'b' / 'reference.jsonl')
    result = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    build = json.loads((args.run / 'source-provenance.json').read_bytes())
    require(build['runner_dll_sha256'] == sha(args.run / 'bin/ResolverEcsPrivate.dll'),
            'zero-cap executed runner DLL digest differs')
    result.update(case=inputs['case'], input_sha256=hashlib.sha256(raw).hexdigest(),
                  controls_rejected=list(CONTROLS), build=build)
    validate_reference(result)
    output = args.run / 'comparison.json'
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(output)


if __name__ == '__main__':
    main()
