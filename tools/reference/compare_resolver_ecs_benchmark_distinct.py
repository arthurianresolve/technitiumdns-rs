#!/usr/bin/env python3
"""Compare pinned-server inferred ECS from benchmarking-range client sockets."""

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
INPUT = ROOT / 'evidence/s05/resolver-ecs-benchmark-distinct-inputs.json'
SOURCES = (
    'tools/reference/capture_resolver_ecs_benchmark_distinct.sh',
    'tools/reference/compare_resolver_ecs_benchmark_distinct.py',
    'tools/reference/ResolverEcsBenchmarkDistinct/ResolverEcsBenchmarkDistinct.csproj',
    'tools/reference/ResolverEcsBenchmarkDistinct/Program.cs',
    'tools/reference/compare_resolver_ecs_private.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-ecs-benchmark-distinct-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
CONTROLS = (
    'changed disjoint client A answer',
    'changed disjoint peer A answer',
    'changed peer query ECS source',
    'changed disjoint peer query ECS source',
    'added warm peer work',
    'changed direct cache ECS metadata',
    'changed disjoint direct cache ECS metadata',
    'added client response ECS',
    'changed loaded assembly digest',
    'reused process',
    'changed committed source digest',
)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def normalize(row):
    result = copy.deepcopy(row)
    for peer in result['peers']:
        query = bytes.fromhex(peer['query_hex'])
        response = bytes.fromhex(peer['response_hex'])
        require(len(query) >= 12 and len(response) >= 12
                and query[:2] == response[:2],
                'benchmark-distinct peer DNS ID correlation changed')
        peer['query_hex'] = (b'\0\0' + query[2:]).hex()
        peer['response_hex'] = (b'\0\0' + response[2:]).hex()
        peer['requester'] = '127.0.0.1:*'
    result['cache_records'].sort(key=lambda record: str(record['ecs']))
    return result


def spec():
    raw = INPUT.read_bytes()
    inputs = json.loads(raw)
    require(inputs == {
        'case': 'S05-ECS-001',
        'scenario': 'benchmark_socket_distinct_peer_answers',
        'name': 'ecs-benchmark-distinct.lab.example.com',
        'answers_by_peer_ecs': {
            '198.18.0.0/24': '192.0.2.84',
            '198.19.0.0/24': '192.0.2.85',
            'none': '192.0.2.84',
        },
        'ttl': 60, 'udp_limit': 1232,
        'first_id': 32450, 'max_source': 24, 'observation_ms': 80,
        'bouncy_castle_sha256': 'ef92fc661e8d7ba8ec4d39a7cdfcdba41f14cb327f0d24fe79d0b5bb428899b5',
        'client_sources': ['198.18.0.31', '198.18.0.32', '198.19.0.33'],
        'client_ecs': None,
    }, 'benchmark-distinct frozen input changed')
    return inputs, raw


def check_trial(header, row, inputs, *, normalized=False):
    scenario = {'name': inputs['scenario'],
                'client_sources': inputs['client_sources'],
                'client_ecs': inputs['client_ecs']}
    check_header(header, scenario, inputs, ROOT)
    require(row['case'] == inputs['case'] and row['scenario'] == scenario['name']
            and len(row['exchanges']) == 3 and row['late_peer_request'] is False,
            'benchmark-distinct trial shape or late peer work changed')
    require([exchange['peer_requests'] for exchange in row['exchanges']] == [1, 0, 1]
            and len(row['peers']) == 2,
            'benchmark-distinct cold/warm/disjoint peer work changed')
    client_answers = ['192.0.2.84', '192.0.2.84', '192.0.2.85']
    for offset, exchange in enumerate(row['exchanges']):
        require(exchange['source'] == scenario['client_sources'][offset],
                'benchmark-distinct bound client source changed')
        ident = inputs['first_id'] + offset
        check_packet(exchange['query_hex'], inputs, ident=ident,
                     response=False, option=b'', label='benchmark-distinct client query')
        check_packet(exchange['response_hex'], dict(inputs, answer=client_answers[offset]), ident=ident,
                     response=True, option=b'', label='benchmark-distinct client reply')
    networks = ['198.18.0.0/24', '198.19.0.0/24']
    for peer, prefix in zip(row['peers'], networks, strict=True):
        if normalized:
            require(peer['requester'] == '127.0.0.1:*',
                    'benchmark-distinct normalized peer socket changed')
        else:
            host, port = peer['requester'].rsplit(':', 1)
            require(host == '127.0.0.1' and port.isdecimal()
                    and 1 <= int(port) <= 65535,
                    'benchmark-distinct peer socket changed')
        network = ipaddress.ip_network(prefix).network_address
        peer_id = check_packet(peer['query_hex'], inputs,
                               ident=0 if normalized else None,
                               response=False, option=ecs_option(network, 24, 0),
                               label='benchmark-distinct peer query')
        check_packet(peer['response_hex'],
                     dict(inputs, answer=inputs['answers_by_peer_ecs'][prefix]), ident=peer_id,
                     response=True, option=ecs_option(network, 24, 24),
                     label='benchmark-distinct peer reply')
    cache = [{'type': 1, 'address': inputs['answers_by_peer_ecs'][prefix], 'ttl': inputs['ttl'],
              'tag_type': 'DnsServerCore.Dns.ResourceRecords.CacheRecordInfo',
              'ecs_property_present': True, 'ecs': prefix} for prefix in networks]
    require(sorted(row['cache_records'], key=lambda record: str(record['ecs'])) == cache,
            'benchmark-distinct direct cache ECS metadata changed')
    return {'scenario': scenario['name'],
            'client_sources': scenario['client_sources'],
            'client_query_ecs': None,
            'peer_query_ecs': networks,
            'peer_response_ecs': networks,
            'client_response_ecs': [None, None, None],
            'peer_requests': [1, 0, 1], 'late_peer_request': False,
            'client_answers': client_answers,
            'peer_answers': [inputs['answers_by_peer_ecs'][prefix] for prefix in networks],
            'cache_records': cache}


def compare(first, second, inputs):
    left, first_row = first
    right, second_row = second
    require(type(left['process']) is int and type(right['process']) is int
            and left['process'] > 0 and right['process'] > 0
            and left['process'] != right['process'],
            'benchmark-distinct capture reused process')
    one = check_trial(left, first_row, inputs)
    two = check_trial(right, second_row, inputs)
    require(one == two, 'benchmark-distinct independent typed result differs')
    require({key: value for key, value in left.items() if key != 'process'}
            == {key: value for key, value in right.items() if key != 'process'},
            'benchmark-distinct process provenance differs')
    normalized_first = normalize(first_row)
    normalized_second = normalize(second_row)
    require(normalized_first == normalized_second,
            'benchmark-distinct independent packets differ')
    require(check_trial(left, normalized_first, inputs, normalized=True) == one,
            'benchmark-distinct normalized typed result differs')
    return {'provenance': left, 'trial': normalized_first,
            'comparison': one,
            'process_ids': [left['process'], right['process']],
            'normalization': {'peer_dns_id': 'zero after verifying query-response equality',
                              'peer_udp_source_port': 'replace valid 127.0.0.1 port with *',
                              'cache_records': 'sort exact records by ECS prefix'}}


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
            'benchmark-distinct source or runner identity changed')
    for name, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{name}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / name) == digest),
                f'benchmark-distinct committed source changed: {name}')


def validate_reference(report, *, require_current=True):
    inputs, raw = spec()
    validate_build(report['build'], require_current=require_current)
    require(report['case'] == inputs['case']
            and report['input_sha256'] == hashlib.sha256(raw).hexdigest()
            and report['controls_rejected'] == list(CONTROLS)
            and len(report['process_ids']) == 2
            and len(set(report['process_ids'])) == 2,
            'benchmark-distinct report identity or process observation changed')
    scenario = {'name': inputs['scenario'],
                'client_sources': inputs['client_sources'],
                'client_ecs': inputs['client_ecs']}
    check_header(report['provenance'], scenario, inputs, ROOT)
    require(report['provenance']['process'] == report['process_ids'][0]
            and check_trial(report['provenance'], report['trial'], inputs,
                            normalized=True) == report['comparison'],
            'benchmark-distinct normalized report changed')


def negative_controls(first, second, inputs, build):
    def reject(label, reason, changed):
        try:
            compare(first, changed, inputs)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'benchmark-distinct control accepted: {label}')

    bad = copy.deepcopy(second)
    wire = bad[1]['exchanges'][2]['response_hex']
    require(wire.count('c0000255') == 1, 'benchmark-distinct A control missing answer')
    bad[1]['exchanges'][2]['response_hex'] = wire.replace('c0000255', 'c0000254')
    reject(CONTROLS[0], 'client reply A answer changed', bad)

    bad = copy.deepcopy(second)
    wire = bad[1]['peers'][1]['response_hex']
    require(wire.count('c0000255') == 1, 'benchmark-distinct peer A control missing answer')
    bad[1]['peers'][1]['response_hex'] = wire.replace('c0000255', 'c0000254')
    reject(CONTROLS[1], 'peer reply A answer changed', bad)

    bad = copy.deepcopy(second)
    wire = bad[1]['peers'][0]['query_hex']
    option = ecs_option(ipaddress.ip_address('198.18.0.0'), 24, 0).hex()
    changed = ecs_option(ipaddress.ip_address('198.18.0.0'), 23, 0).hex()
    require(wire.count(option) == 1, 'benchmark-distinct peer ECS control missing option')
    bad[1]['peers'][0]['query_hex'] = wire.replace(option, changed)
    reject(CONTROLS[2], 'peer query ECS option changed', bad)

    bad = copy.deepcopy(second)
    wire = bad[1]['peers'][1]['query_hex']
    option = ecs_option(ipaddress.ip_address('198.19.0.0'), 24, 0).hex()
    changed = ecs_option(ipaddress.ip_address('198.18.0.0'), 24, 0).hex()
    require(wire.count(option) == 1, 'benchmark-distinct disjoint peer ECS control missing option')
    bad[1]['peers'][1]['query_hex'] = wire.replace(option, changed)
    reject(CONTROLS[3], 'peer query ECS option changed', bad)

    bad = copy.deepcopy(second)
    bad[1]['exchanges'][1]['peer_requests'] = 1
    reject(CONTROLS[4], 'cold/warm/disjoint peer work changed', bad)

    bad = copy.deepcopy(second)
    next(record for record in bad[1]['cache_records']
         if record['ecs'] == '198.18.0.0/24')['ecs'] = None
    reject(CONTROLS[5], 'direct cache ECS metadata changed', bad)

    bad = copy.deepcopy(second)
    next(record for record in bad[1]['cache_records']
         if record['ecs'] == '198.19.0.0/24')['ecs'] = None
    reject(CONTROLS[6], 'direct cache ECS metadata changed', bad)

    bad = copy.deepcopy(second)
    wire = bytes.fromhex(bad[1]['exchanges'][1]['response_hex'])
    require(wire[-2:] == b'\0\0', 'benchmark-distinct client ECS control missing empty OPT')
    bad[1]['exchanges'][1]['response_hex'] = (
        wire[:-2] + b'\0\x08' + b'\0\x08\0\x04\0\x01\0\0').hex()
    reject(CONTROLS[7], 'client reply ECS option changed', bad)

    bad = copy.deepcopy(second)
    bad[0]['assemblies'][0]['sha256'] = '0' * 64
    reject(CONTROLS[8], 'loaded assembly digest changed', bad)

    bad = copy.deepcopy(second)
    bad[0]['process'] = first[0]['process']
    reject(CONTROLS[9], 'capture reused process', bad)

    bad = copy.deepcopy(build)
    bad['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        validate_build(bad)
    except ValueError as error:
        require('committed source changed' in str(error),
                f'{CONTROLS[10]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'benchmark-distinct control accepted: {CONTROLS[10]}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', nargs='?', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.report:
        require(args.run is None, 'offline validation does not start a capture')
        validate_reference(json.loads(args.report.read_bytes()))
        print('Pinned original benchmark-distinct ECS report verified offline.')
        return
    require(args.run is not None, 'supply a captured run or --report')
    inputs, raw = spec()
    build = json.loads((args.run / 'source-provenance.json').read_bytes())
    require(build['runner_dll_sha256'] == sha(args.run / 'bin/ResolverEcsBenchmarkDistinct.dll'),
            'benchmark-distinct executed runner DLL digest differs')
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
