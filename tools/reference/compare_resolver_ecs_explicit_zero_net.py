#!/usr/bin/env python3
"""Compare pinned-daemon explicit 0.0.0.0/8 ECS packets in independent processes."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess

from compare_policy_lists import read_capture, require
from compare_resolver_ecs import validate_provenance
from compare_resolver_ecs_cap_wire import normalize, packet
from compare_resolver_ecs_wire import ecs_option


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-ecs-explicit-zero-net-inputs.json'
SOURCES = (
    'tools/reference/capture_resolver_ecs_explicit_zero_net.sh',
    'tools/reference/compare_resolver_ecs_explicit_zero_net.py',
    'tools/reference/ResolverReply/ResolverReply.csproj',
    'tools/reference/ResolverReply/Program.cs',
    'tools/reference/ResolverReply/ResolverEcsCap.cs',
    'tools/reference/compare_resolver_ecs_cap_wire.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/compare_resolver_ecs.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-ecs-explicit-zero-net-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
CONTROLS = (
    'changed client A answer',
    'changed warm ECS scope',
    'changed peer query ECS source',
    'added warm peer work',
    'changed direct cache ECS scope',
    'changed loaded assembly digest',
    'reused process',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def spec():
    data = INPUT.read_bytes()
    inputs = json.loads(data)
    require(inputs == {
        'case': 'S05-ECS-001',
        'name': 'ecs-explicit-zero-net.lab.example.com',
        'client_address': '0.1.2.3', 'client_source': 8, 'max_source': 24,
        'peer_scope': 8, 'answer': '192.0.2.81', 'ttl': 120,
        'udp_limit': 1232, 'first_id': 28800, 'observation_ms': 50,
    }, 'explicit 0NET ECS input profile changed')
    return inputs, data


def validate_trial(row, inputs, *, normalized=False):
    require(row['case'] == inputs['case'] and row['peer_requests'] == len(row['peers']) == 1,
            'explicit 0NET case or peer count changed')
    first = inputs['first_id']
    cold = packet(row['cold']['query_hex'], row['cold']['response_hex'], inputs,
                  first, 8, 8, 8)
    warm = packet(row['warm']['query_hex'], row['warm']['response_hex'], inputs,
                  first + 1, 8, 8, 8)
    peer, = row['peers']
    query = bytes.fromhex(peer['query_hex'])
    response = bytes.fromhex(peer['response_hex'])
    require(len(query) >= 2 and len(response) >= 2 and query[:2] == response[:2],
            'explicit 0NET peer transaction ID changed')
    ident = int.from_bytes(query[:2], 'big')
    if normalized:
        require(ident == 0 and peer['requester'] == '127.0.0.1:*',
                'explicit 0NET normalized peer observer changed')
    else:
        address, port = peer['requester'].rsplit(':', 1)
        require(address == '127.0.0.1' and port.isdecimal() and 1 <= int(port) <= 65535,
                'explicit 0NET peer observer changed')
    upstream = packet(peer['query_hex'], peer['response_hex'], inputs,
                      ident, 8, 8, 8, peer=True)
    expected_cache = {'address': inputs['answer'], 'ttl': inputs['ttl'],
                      'source': 8, 'scope': 8}
    require(row['cache'] == expected_cache,
            'explicit 0NET direct cache ECS state changed')
    return {'cold': cold, 'warm': warm, 'upstream': upstream,
            'peer_requests': 1, 'cache': expected_cache}


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left['process']) is int and type(right['process']) is int
            and left['process'] > 0 and right['process'] > 0
            and left['process'] != right['process'],
            'explicit 0NET capture reused a process')
    provenance = {key: value for key, value in left.items() if key != 'process'}
    other = {key: value for key, value in right.items() if key != 'process'}
    for actual in (provenance, other):
        validate_provenance(actual, inputs, 'DnsServer UDP/Forwarder')
        require(actual['peer_observer_control'] is True
                and actual['max_source'] == inputs['max_source']
                and actual['forwarder_peer'] == '127.0.0.11:53011'
                and actual['observation_ms'] == inputs['observation_ms'],
                'explicit 0NET provenance or peer observer changed')
    require(provenance == other and len(first_rows) == len(second_rows) == 1,
            'explicit 0NET process provenance or trial count changed')
    validate_trial(first_rows[0], inputs)
    validate_trial(second_rows[0], inputs)
    one = normalize(first_rows[0])
    two = normalize(second_rows[0])
    require(one == two, 'explicit 0NET independent packets differ')
    observed = validate_trial(one, inputs, normalized=True)
    require(validate_trial(two, inputs, normalized=True) == observed,
            'explicit 0NET independent typed result differs')
    return {'provenance': provenance, 'trial': one,
            'comparison': observed,
            'normalization': {'peer_dns_id': 'zero after verifying query-response equality',
                              'peer_udp_source_port': 'replace valid 127.0.0.1 port with *'}}


def negative_controls(first, second, inputs):
    address = ipaddress.ip_address(inputs['client_address'])

    def reject(label, reason, changed):
        try:
            compare(first, changed, inputs)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'explicit 0NET negative control accepted: {label}')

    bad = copy.deepcopy(second)
    wire = bad[1][0]['cold']['response_hex']
    require(wire.count('c0000251') == 1, 'explicit 0NET A control missing answer')
    bad[1][0]['cold']['response_hex'] = wire.replace('c0000251', 'c0000263')
    reject(CONTROLS[0], 'client A answer differs', bad)

    bad = copy.deepcopy(second)
    wire = bad[1][0]['warm']['response_hex']
    option = ecs_option(address, 8, 8).hex()
    require(wire.count(option) == 1, 'explicit 0NET warm ECS control missing option')
    bad[1][0]['warm']['response_hex'] = wire.replace(option, ecs_option(address, 8, 0).hex())
    reject(CONTROLS[1], 'client ECS differs', bad)

    bad = copy.deepcopy(second)
    wire = bad[1][0]['peers'][0]['query_hex']
    option = ecs_option(address, 8, 0).hex()
    require(wire.count(option) == 1, 'explicit 0NET peer ECS control missing option')
    bad[1][0]['peers'][0]['query_hex'] = wire.replace(option, ecs_option(address, 7, 0).hex())
    reject(CONTROLS[2], 'peer ECS query differs', bad)

    bad = copy.deepcopy(second)
    bad[1][0]['peer_requests'] = 2
    reject(CONTROLS[3], 'peer count changed', bad)

    bad = copy.deepcopy(second)
    bad[1][0]['cache']['scope'] = 0
    reject(CONTROLS[4], 'direct cache ECS state changed', bad)

    bad = copy.deepcopy(second)
    bad[0]['assemblies'][0]['sha256'] = '0' * 64
    reject(CONTROLS[5], 'loaded assembly digest differs', bad)
    reject(CONTROLS[6], 'reused a process', first)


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
            'explicit 0NET runner source or DLL identity changed')
    for path, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'explicit 0NET committed source changed: {path}')


def validate_reference(report, *, require_current=True):
    inputs, data = spec()
    validate_build(report['build'], require_current=require_current)
    require(report['case'] == inputs['case']
            and report['input_sha256'] == hashlib.sha256(data).hexdigest()
            and report['controls_rejected'] == list(CONTROLS)
            and len(report['process_ids']) == 2
            and all(type(pid) is int and pid > 0 for pid in report['process_ids'])
            and report['process_ids'][0] != report['process_ids'][1],
            'explicit 0NET report identity or process observation changed')
    validate_provenance(report['provenance'], inputs, 'DnsServer UDP/Forwarder')
    require(validate_trial(report['trial'], inputs, normalized=True) == report['comparison'],
            'explicit 0NET normalized report differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', nargs='?', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.report:
        require(args.run is None, 'offline validation does not start a capture')
        validate_reference(json.loads(args.report.read_bytes()), require_current=False)
        print('Committed original explicit 0NET ECS report verified offline.')
        return
    require(args.run is not None, 'supply a captured run or --report')
    inputs, data = spec()
    build = json.loads((args.run / 'source-provenance.json').read_bytes())
    require(build['runner_dll_sha256'] == sha(args.run / 'bin/ResolverReply.dll'),
            'explicit 0NET executed runner DLL digest differs')
    first, second = [read_capture(args.run / f'reference-{capture}.jsonl')
                     for capture in ('a', 'b')]
    result = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    result.update(case=inputs['case'], input_sha256=hashlib.sha256(data).hexdigest(),
                  process_ids=[first[0]['process'], second[0]['process']],
                  controls_rejected=list(CONTROLS),
                  build=build)
    validate_reference(result)
    output = args.run / 'comparison.json'
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(output)


if __name__ == '__main__':
    main()
