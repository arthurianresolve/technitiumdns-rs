#!/usr/bin/env python3
"""Compare independent pinned-daemon ECS private-source observations."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import struct
import subprocess

from compare_policy_lists import require
from compare_resolver_ecs_wire import ecs_option, question_wire
from policy_report_wire import record_sections


SOURCES = (
    'tools/reference/ResolverEcsPrivate/ResolverEcsPrivate.csproj',
    'tools/reference/ResolverEcsPrivate/Program.cs',
    'tools/reference/capture_resolver_ecs_private.sh',
    'tools/reference/compare_resolver_ecs_private.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-ecs-private-source-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
CONTROLS = (
    'private socket upstream ECS', 'explicit private cold client ECS',
    'public socket upstream ECS', 'warm peer work', 'cache ECS metadata',
    'late peer request', 'loaded assembly digest', 'reused process',
    'independent source digest', 'client A answer',
)
EXPECTED = (
    ('private_socket_no_client_ecs', None, None, None),
    ('explicit_private_client_ecs', None, '10.77.88.0/24', None),
    ('public_socket_no_client_ecs', '192.0.2.0/24', None, '192.0.2.0/24'),
)


def load_trials(directory, inputs):
    return [[read_trial(directory / f'{label}-{index}' / 'reference.jsonl')
             for index in range(len(inputs['scenarios']))] for label in ('a', 'b')]


def read_trial(path):
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    require(len(rows) == 2, f'private-source capture missing header or result: {path}')
    return rows


def check_inputs(inputs):
    require(inputs['case'] == 'S05-ECS-001'
            and inputs['name'] == 'lab.example.com'
            and inputs['answer'] == '192.0.2.71'
            and inputs['ttl'] == 60 and inputs['udp_limit'] == 1232
            and inputs['first_id'] == 32200 and inputs['max_source'] == 24
            and inputs['observation_ms'] == 80
            and inputs['bouncy_castle_sha256']
            == 'ef92fc661e8d7ba8ec4d39a7cdfcdba41f14cb327f0d24fe79d0b5bb428899b5'
            and [row['name'] for row in inputs['scenarios']] == [item[0] for item in EXPECTED]
            and inputs['scenarios'][0]['client_sources'] == ['127.0.0.31', '127.0.0.32']
            and inputs['scenarios'][0]['client_ecs'] is None
            and inputs['scenarios'][1]['client_sources'] == ['127.0.0.31', '127.0.0.32']
            and inputs['scenarios'][1]['client_ecs'] == {'address': '10.77.88.0', 'source': 24}
            and inputs['scenarios'][2]['client_sources'] == ['192.0.2.31', '192.0.2.32']
            and inputs['scenarios'][2]['client_ecs'] is None,
            'private-source inputs changed')


def expected_assemblies(inputs, root):
    s00 = json.loads((root / 'evidence/s00/review-2026-12-15/reproduction.json').read_text())
    s04 = json.loads((root / 'evidence/s04/core-wire-reference.json').read_text())
    hashes = {row['identity']: row['sha256']
              for row in s04['provenance']['assemblies']
              if row['identity'].split(',')[0] in (
                  'DnsServerCore', 'TechnitiumLibrary.Net', 'DnsServerCore.ApplicationCommon')}
    require(len(hashes) == 3
            and all(hashes[next(identity for identity in hashes if identity.startswith(name + ', '))]
                    == s00['build_sha256'][name]
                    for name in ('DnsServerCore', 'TechnitiumLibrary.Net')),
            'private-source pinned assembly inventories disagree')
    hashes['BouncyCastle.Cryptography, Version=2.0.0.0, Culture=neutral, PublicKeyToken=072edcf4a5328938'] = inputs['bouncy_castle_sha256']
    return hashes


def check_header(header, scenario, inputs, root):
    hashes = expected_assemblies(inputs, root)
    require(type(header['process']) is int and header['process'] > 0
            and header['runtime'] == '10.0.16' and header['culture'] == 'en-US'
            and header['path'] == 'DnsServer UDP/Forwarder'
            and header['case_id'] == inputs['case']
            and header['scenario'] == scenario['name']
            and header['peer_observer_control'] is True
            and header['ecs_enabled'] is True
            and header['max_source'] == inputs['max_source']
            and header['forwarder_peer'] == '127.0.0.11:53011'
            and header['observation_ms'] == inputs['observation_ms'],
            'private-source capture identity or observer changed')
    observed = {row['identity']: row['sha256']
                for row in header['assemblies']}
    require(len(header['assemblies']) == len(hashes) and observed == hashes,
            'private-source loaded assembly digest changed')


def check_packet(raw, inputs, *, ident, response, option, label):
    wire = bytes.fromhex(raw)
    require(len(wire) >= 12, f'{label} DNS header truncated')
    actual_id, flags, questions, answers, authority, additionals = struct.unpack_from('!6H', wire)
    require((ident is None or actual_id == ident)
            and (flags, questions, answers, authority, additionals)
            == ((0x8180 if response else 0x0100), 1, (1 if response else 0), 0, 1)
            and wire[12:12 + len(question_wire(inputs['name']))] == question_wire(inputs['name']),
            f'{label} DNS header or question changed')
    answer, ns, additional = record_sections(wire)
    require(not ns and len(additional) == 1,
            f'{label} DNS sections changed')
    if response:
        require(len(answer) == 1 and answer[0].owner == inputs['name']
                and answer[0].kind == 1 and answer[0].dns_class == 1
                and answer[0].ttl == inputs['ttl']
                and answer[0].data == ipaddress.ip_address(inputs['answer']).packed,
                f'{label} A answer changed')
    else:
        require(not answer, f'{label} query answer section changed')
    opt, = additional
    require(opt.owner == '' and opt.kind == 41
            and opt.dns_class == inputs['udp_limit'] and opt.ttl == 0
            and opt.data == option,
            f'{label} ECS option changed')
    return actual_id


def check_trial(header, row, scenario, expected, inputs, root):
    check_header(header, scenario, inputs, root)
    name, peer_network, cold_ecs, cache_ecs = expected
    require(row['case'] == inputs['case'] and row['scenario'] == name
            and len(row['exchanges']) == 2
            and row['late_peer_request'] is False,
            'private-source late peer request or trial shape changed')
    require([entry['peer_requests'] for entry in row['exchanges']] == [1, 0]
            and len(row['peers']) == 1, 'private-source warm peer work changed')
    client_option = b''
    if scenario['client_ecs'] is not None:
        client_option = ecs_option(ipaddress.ip_address(scenario['client_ecs']['address']),
                                   scenario['client_ecs']['source'], 0)
    for offset, exchange in enumerate(row['exchanges']):
        require(exchange['source'] == scenario['client_sources'][offset],
                'private-source client address changed')
        check_packet(exchange['query_hex'], inputs, ident=inputs['first_id'] + offset,
                     response=False, option=client_option, label='client query')
        response_option = (ecs_option(ipaddress.ip_address('10.77.88.0'), 24, 0)
                           if offset == 0 and cold_ecs else b'')
        check_packet(exchange['response_hex'], inputs, ident=inputs['first_id'] + offset,
                     response=True, option=response_option,
                     label='explicit private cold client' if offset == 0 and cold_ecs else 'client reply')
    peer, = row['peers']
    host, port = peer['requester'].rsplit(':', 1)
    require(host == '127.0.0.1' and port.isdecimal() and 1 <= int(port) <= 65535,
            'private-source peer endpoint changed')
    peer_query_option = (ecs_option(ipaddress.ip_address('192.0.2.0'), 24, 0)
                         if peer_network else b'')
    peer_id = check_packet(peer['query_hex'], inputs, ident=None, response=False,
                           option=peer_query_option, label='public socket upstream' if peer_network else 'private socket upstream')
    peer_response_option = (ecs_option(ipaddress.ip_address('192.0.2.0'), 24, 24)
                            if peer_network else b'')
    check_packet(peer['response_hex'], inputs, ident=peer_id, response=True,
                 option=peer_response_option, label='peer reply')
    require(row['cache_records'] == [{
        'type': 1, 'address': inputs['answer'], 'ttl': inputs['ttl'],
        'tag_type': 'DnsServerCore.Dns.ResourceRecords.CacheRecordInfo',
        'ecs_property_present': True, 'ecs': cache_ecs,
    }], 'private-source cache ECS metadata changed')
    return {'scenario': name, 'client_sources': scenario['client_sources'],
            'client_query_ecs': None if not client_option else '10.77.88.0/24',
            'peer_query_ecs': peer_network,
            'peer_response_ecs': peer_network,
            'client_response_ecs': [cold_ecs, None],
            'peer_requests': [1, 0], 'late_peer_request': False,
            'answer': inputs['answer'], 'cache_record_ecs': cache_ecs}


def compare(first, second, inputs, root):
    require(len(first) == len(second) == len(EXPECTED),
            'private-source scenario membership changed')
    process_ids = []
    results = []
    for index, (left, right, scenario, expected) in enumerate(zip(
            first, second, inputs['scenarios'], EXPECTED, strict=True)):
        first_header, first_row = left
        second_header, second_row = right
        a = check_trial(first_header, first_row, scenario, expected, inputs, root)
        b = check_trial(second_header, second_row, scenario, expected, inputs, root)
        require(a == b, f'private-source scenario {index} independent result changed')
        process_ids.extend((first_header['process'], second_header['process']))
        results.append(a)
    require(len(set(process_ids)) == len(process_ids),
            'private-source reused process')
    return results, process_ids


def reject_controls(first, second, inputs, root, build):
    results = []

    def mutated(index, change, reason):
        a, b = copy.deepcopy(first), copy.deepcopy(second)
        change(a, b)
        try:
            compare(a, b, inputs, root)
        except ValueError as error:
            require(reason in str(error), f'{CONTROLS[index]} rejected for wrong reason: {error}')
            results.append(CONTROLS[index])
            return
        raise ValueError(f'negative control accepted: {CONTROLS[index]}')

    option = ecs_option(ipaddress.ip_address('127.0.0.0'), 24, 0)
    def add_option(raw):
        packet = bytes.fromhex(raw)
        require(packet[-2:] == b'\0\0', 'control packet did not have empty OPT')
        return (packet[:-2] + struct.pack('!H', len(option)) + option).hex()

    mutated(0, lambda a, b: b[0][1]['peers'][0].__setitem__(
        'query_hex', add_option(b[0][1]['peers'][0]['query_hex'])),
        'private socket upstream ECS option changed')
    private = ecs_option(ipaddress.ip_address('10.77.88.0'), 24, 0)
    def remove_private(raw):
        packet = bytes.fromhex(raw)
        require(packet.endswith(private), 'control packet did not have private client ECS')
        return (packet[:-(len(private) + 2)] + b'\0\0').hex()
    mutated(1, lambda a, b: b[1][1]['exchanges'][0].__setitem__(
        'response_hex', remove_private(b[1][1]['exchanges'][0]['response_hex'])),
        'explicit private cold client ECS option changed')
    public = ecs_option(ipaddress.ip_address('192.0.2.0'), 24, 0)
    def remove_public(raw):
        packet = bytes.fromhex(raw)
        require(packet.endswith(public), 'control packet did not have public upstream ECS')
        return (packet[:-(len(public) + 2)] + b'\0\0').hex()
    mutated(2, lambda a, b: b[2][1]['peers'][0].__setitem__(
        'query_hex', remove_public(b[2][1]['peers'][0]['query_hex'])),
        'public socket upstream ECS option changed')
    mutated(3, lambda a, b: b[0][1]['exchanges'][1].__setitem__('peer_requests', 1),
            'private-source warm peer work changed')
    mutated(4, lambda a, b: b[0][1]['cache_records'][0].__setitem__('ecs', '127.0.0.0/24'),
            'private-source cache ECS metadata changed')
    mutated(5, lambda a, b: b[0][1].__setitem__('late_peer_request', True),
            'private-source late peer request')
    mutated(6, lambda a, b: b[0][0]['assemblies'][0].__setitem__('sha256', '0' * 64),
            'private-source loaded assembly digest changed')
    mutated(7, lambda a, b: b[0][0].__setitem__('process', a[0][0]['process']),
            'private-source reused process')
    bad = copy.deepcopy(build)
    bad['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        check_build(bad, root, None, None, require_committed=False)
    except ValueError as error:
        require('private-source source digest changed' in str(error),
                f'{CONTROLS[8]} rejected for wrong reason: {error}')
        results.append(CONTROLS[8])
    else:
        raise ValueError(f'negative control accepted: {CONTROLS[8]}')
    def alter_answer(raw):
        packet = bytearray.fromhex(raw)
        answer, _, _ = record_sections(bytes(packet))
        require(len(answer) == 1 and len(answer[0].data) == 4,
                'control client answer was not a single IPv4 A')
        packet[answer[0].offset + 3] ^= 1
        return packet.hex()
    mutated(9, lambda a, b: b[0][1]['exchanges'][1].__setitem__(
        'response_hex', alter_answer(b[0][1]['exchanges'][1]['response_hex'])),
        'client reply A answer changed')
    return results


def check_build(build, root, raw, directory, *, require_committed):
    commit = build.get('source_commit')
    runner_digest = build.get('runner_dll_sha256')
    require(set(build['source_sha256']) == set(SOURCES)
            and type(commit) is str and re.fullmatch(r'[0-9a-f]{40}', commit)
            and subprocess.run(['git', 'cat-file', '-e', commit + '^{commit}'],
                               cwd=root, check=False, capture_output=True).returncode == 0
            and subprocess.run(['git', 'merge-base', '--is-ancestor',
                                commit, 'HEAD'], cwd=root,
                               check=False, capture_output=True).returncode == 0
            and build['dotnet_sdk'] == '10.0.405'
            and build['technitium_library_commit'] == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and build['dns_server_commit'] == '9c16176002f17d88a255180d2668169411dc39e7'
            and type(runner_digest) is str
            and re.fullmatch(r'[0-9a-f]{64}', runner_digest),
            'private-source build provenance changed')
    if raw is not None:
        require(build['input_sha256'] == hashlib.sha256(raw).hexdigest(),
                'private-source input digest changed')
    for path, digest in build['source_sha256'].items():
        require(hashlib.sha256((root / path).read_bytes()).hexdigest() == digest,
                f'private-source source digest changed: {path}')
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=root, text=True).strip()
    require(build['source_committed'] is (not bool(dirty)),
            'private-source committed status changed')
    if require_committed:
        require(build['source_committed'] is True and not dirty,
                'private-source report is provisional')
    if build['source_committed']:
        for path, digest in build['source_sha256'].items():
            recorded = subprocess.run(['git', 'show', f"{build['source_commit']}:{path}"],
                                      cwd=root, check=False, capture_output=True)
            require(recorded.returncode == 0
                    and hashlib.sha256(recorded.stdout).hexdigest() == digest,
                    f'private-source source not committed at capture: {path}')
    if directory is not None:
        require(hashlib.sha256((directory / 'bin/ResolverEcsPrivate.dll').read_bytes()).hexdigest()
                == build['runner_dll_sha256'], 'private-source runner DLL digest changed')


def validate_report(report, inputs_path, root):
    raw = inputs_path.read_bytes()
    inputs = json.loads(raw)
    check_inputs(inputs)
    check_build(report['fixture_build'], root, raw, None, require_committed=True)
    loaded = report.get('loaded_assemblies')
    require(type(loaded) is list and len(loaded) == 4
            and {entry['identity']: entry['sha256'] for entry in loaded}
            == expected_assemblies(inputs, root),
            'private-source normalized loaded assembly identity or digest changed')
    require(report['case'] == inputs['case']
            and report['input_sha256'] == hashlib.sha256(raw).hexdigest()
            and report['controls_rejected'] == list(CONTROLS)
            and len(report['process_ids']) == 6
            and all(type(pid) is int and pid > 0 for pid in report['process_ids'])
            and len(set(report['process_ids'])) == 6,
            'private-source report identity, controls or processes changed')
    expected = [
        {'scenario': name, 'client_sources': scenario['client_sources'],
         'client_query_ecs': None if scenario['client_ecs'] is None else '10.77.88.0/24',
         'peer_query_ecs': peer, 'peer_response_ecs': peer,
         'client_response_ecs': [cold, None], 'peer_requests': [1, 0],
         'late_peer_request': False, 'answer': inputs['answer'], 'cache_record_ecs': cache}
        for (name, peer, cold, cache), scenario in zip(EXPECTED, inputs['scenarios'], strict=True)
    ]
    require(report['results'] == expected,
            'private-source normalized result changed')


def main(directory, inputs_path):
    root = inputs_path.parents[2]
    raw = inputs_path.read_bytes()
    inputs = json.loads(raw)
    check_inputs(inputs)
    first, second = load_trials(directory, inputs)
    results, process_ids = compare(first, second, inputs, root)
    build = json.loads((directory / 'provenance.json').read_text())
    check_build(build, root, raw, directory, require_committed=False)
    controls = reject_controls(first, second, inputs, root, build)
    report = {'case': inputs['case'], 'input_sha256': build['input_sha256'],
              'fixture_build': build, 'process_ids': process_ids,
              'loaded_assemblies': first[0][0]['assemblies'],
              'results': results, 'controls_rejected': controls}
    (directory / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    if build['source_committed']:
        validate_report(report, inputs_path, root)
    print('Three original ECS private-source scenarios agreed across six independent processes; '
          'ten cause-specific controls rejected.')
    print('Source provenance:', 'committed' if build['source_committed'] else 'provisional-uncommitted')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', nargs='?', type=Path)
    parser.add_argument('inputs', nargs='?', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.report is not None:
        require(args.run is None and args.inputs is None,
                '--report cannot be combined with a raw run')
        path = args.report.parent / 'resolver-ecs-private-source-inputs.json'
        validate_report(json.loads(args.report.read_text()), path, path.parents[2])
        print('Committed original ECS private-source evidence verified offline.')
    else:
        require(args.run is not None and args.inputs is not None,
                'raw run and input path are required')
        main(args.run, args.inputs)
