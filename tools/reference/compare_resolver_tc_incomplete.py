#!/usr/bin/env python3
"""Compare two pinned-original incomplete-TC UDP to TCP fallback captures."""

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
from policy_report_wire import read_name, record_sections


ROOT = Path(__file__).resolve().parents[2]
SOURCES = (
    'tools/reference/ResolverTcIncomplete/ResolverTcIncomplete.csproj',
    'tools/reference/ResolverTcIncomplete/Program.cs',
    'tools/reference/capture_resolver_tc_incomplete.sh',
    'tools/reference/compare_resolver_tc_incomplete.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-tc-incomplete-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
CONTROLS = (
    'client A answer changed', 'TCP peer A answer changed',
    'incomplete UDP TC cleared', 'incomplete UDP answer count removed',
    'warm peer work introduced', 'loaded assembly digest changed',
    'process identity reused', 'source digest changed',
    'UDP parse exception changed', 'TCP retry ID changed',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_inputs(inputs):
    require(inputs == {
        'case': 'S05-FORWARD-002',
        'scenario': 'correlated_incomplete_tc_udp',
        'name': 'incomplete-tc.lab.example',
        'address': '192.0.2.42',
        'ttl': 60,
        'udp_limit': 1232,
        'first_id': 22300,
        'client_sources': ['127.0.0.31', '127.0.0.32'],
        'quiet_ms': 100,
        'bouncy_castle_sha256':
            'ef92fc661e8d7ba8ec4d39a7cdfcdba41f14cb327f0d24fe79d0b5bb428899b5',
    }, 'TC-incomplete frozen inputs changed')


def expected_assemblies(inputs):
    s00 = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_text())
    s04 = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_text())
    hashes = {row['identity']: row['sha256']
              for row in s04['provenance']['assemblies']
              if row['identity'].split(',')[0] in (
                  'DnsServerCore', 'TechnitiumLibrary.Net', 'DnsServerCore.ApplicationCommon')}
    require(len(hashes) == 3
            and all(hashes[next(identity for identity in hashes if identity.startswith(name + ', '))]
                    == s00['build_sha256'][name]
                    for name in ('DnsServerCore', 'TechnitiumLibrary.Net')),
            'TC-incomplete pinned assembly inventories disagree')
    hashes['BouncyCastle.Cryptography, Version=2.0.0.0, Culture=neutral, PublicKeyToken=072edcf4a5328938'] = inputs['bouncy_castle_sha256']
    return hashes


def check_header(header, inputs):
    require(type(header.get('process')) is int and header['process'] > 0
            and header.get('runtime') == '10.0.16'
            and header.get('culture') == 'en-US'
            and header.get('path') == 'DnsServer UDP/Forwarder/TCP fallback/CacheZoneManager'
            and header.get('case_id') == inputs['case']
            and header.get('scenario') == inputs['scenario']
            and header.get('peer_observer_udp') is True
            and header.get('peer_observer_tcp') is True
            and header.get('forwarder_peer') == '127.0.0.11:53012'
            and header.get('observation_ms') == inputs['quiet_ms'],
            'TC-incomplete capture identity or observer changed')
    assemblies = header.get('assemblies')
    require(type(assemblies) is list and len(assemblies) == 4
            and {row['identity']: row['sha256'] for row in assemblies}
            == expected_assemblies(inputs),
            'TC-incomplete loaded assembly digest changed')


def header_question(raw, inputs):
    wire = bytes.fromhex(raw)
    require(len(wire) >= 12, 'TC-incomplete DNS header truncated')
    ident, flags, qd, an, ns, ar = struct.unpack_from('!6H', wire)
    name, end = read_name(wire, 12)
    require(name == inputs['name'] and wire[end:end + 4] == b'\0\1\0\1',
            'TC-incomplete DNS question changed')
    return wire, ident, flags, (qd, an, ns, ar), end + 4


def normal_packet(raw, inputs, *, ident=None, response=False, answer=False, label):
    wire, found_id, flags, counts, _ = header_question(raw, inputs)
    require((ident is None or found_id == ident)
            and flags == (0x8180 if response else 0x0100)
            and counts == (1, int(answer), 0, 1),
            f'TC-incomplete {label} header changed')
    answers, authorities, additional = record_sections(wire)
    require(len(answers) == int(answer) and not authorities
            and len(additional) == 1 and additional[0].kind == 41
            and additional[0].dns_class == inputs['udp_limit']
            and additional[0].data == b'',
            f'TC-incomplete {label} sections changed')
    if answer:
        record, = answers
        require(record.owner == inputs['name'] and record.kind == 1
                and record.dns_class == 1 and record.ttl == inputs['ttl']
                and record.data == ipaddress.IPv4Address(inputs['address']).packed,
                f'TC-incomplete {label} A answer changed')
    return found_id


def incomplete_packet(raw, inputs, ident, exception):
    wire, found_id, flags, counts, end = header_question(raw, inputs)
    require(found_id == ident and flags == 0x8380 and counts == (1, 1, 0, 0)
            and len(wire) == end and exception == 'System.IO.EndOfStreamException',
            'TC-incomplete UDP TC or claimed answer changed')
    try:
        record_sections(wire)
    except (ValueError, IndexError, struct.error):
        pass
    else:
        raise ValueError('TC-incomplete UDP answer section unexpectedly parses')
    return exception


def source_endpoint(value, expected_ip=None):
    host, port = value.rsplit(':', 1)
    require((expected_ip is None or host == expected_ip)
            and ipaddress.IPv4Address(host).is_loopback
            and port.isdecimal() and 0 < int(port) <= 65535,
            'TC-incomplete source endpoint changed')


def check_trial(header, row, inputs):
    check_header(header, inputs)
    require(row.get('case') == inputs['case']
            and row.get('scenario') == inputs['scenario']
            and row.get('late_udp_peer_request') is False
            and row.get('late_tcp_peer_request') is False
            and type(row.get('clients')) is list and len(row['clients']) == 2
            and type(row.get('peers')) is list and len(row['peers']) == 2,
            'TC-incomplete trial shape or late peer work changed')
    clients = row['clients']
    peers = row['peers']
    require([entry.get('peer_requests') for entry in clients] == [2, 0]
            and [entry.get('transport') for entry in peers] == ['udp', 'tcp'],
            'TC-incomplete UDP/TCP peer order or warm work changed')
    for index, entry in enumerate(clients):
        require(entry['phase'] == ('cold' if index == 0 else 'warm'),
                'TC-incomplete client phase changed')
        source_endpoint(entry['source'], inputs['client_sources'][index])
        ident = inputs['first_id'] + index
        normal_packet(entry['query_hex'], inputs, ident=ident,
                      label='client query')
        normal_packet(entry['response_hex'], inputs, ident=ident,
                      response=True, answer=True, label='client response')
    source_endpoint(peers[0]['source'], '127.0.0.1')
    source_endpoint(peers[1]['source'], '127.0.0.1')
    udp_id = normal_packet(peers[0]['query_hex'], inputs, label='UDP peer query')
    exception = incomplete_packet(peers[0]['response_hex'], inputs,
                                  udp_id, peers[0]['parse_exception'])
    tcp_id = normal_packet(peers[1]['query_hex'], inputs, label='TCP peer query')
    normal_packet(peers[1]['response_hex'], inputs, ident=tcp_id,
                  response=True, answer=True, label='TCP peer response')
    require(tcp_id == udp_id, 'TC-incomplete TCP retry ID changed')
    require(row.get('cache_records') == [{'owner': inputs['name'], 'type': 1,
                                          'ttl': inputs['ttl'], 'data': inputs['address']}],
            'TC-incomplete direct cache answer changed')
    return {'client_rcodes': [0, 0], 'client_addresses': [inputs['address']] * 2,
            'client_ttls': [inputs['ttl']] * 2,
            'peer_transports': ['udp', 'tcp'], 'peer_requests': [2, 0],
            'udp_tc': True, 'udp_incomplete': True,
            'udp_parse_exception': exception, 'udp_tcp_id_same': True,
            'tcp_answer': inputs['address'], 'cache_answer': inputs['address'],
            'cache_ttl': inputs['ttl'], 'late_udp_peer_request': False,
            'late_tcp_peer_request': False}


def compare(first, second, inputs):
    require(first[0]['process'] != second[0]['process'],
            'TC-incomplete original processes reused')
    a = check_trial(*first, inputs)
    b = check_trial(*second, inputs)
    require(a == b, 'TC-incomplete independent observations differ')
    return a, [first[0]['process'], second[0]['process']]


def check_build(build, *, raw=None, directory=None, committed=False):
    commit = build.get('source_commit')
    require(set(build.get('source_sha256', {})) == set(SOURCES)
            and type(commit) is str and re.fullmatch(r'[0-9a-f]{40}', commit)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, capture_output=True, check=False).returncode == 0
            and build.get('dotnet_sdk') == '10.0.405'
            and build.get('technitium_library_commit') == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and build.get('dns_server_commit') == '9c16176002f17d88a255180d2668169411dc39e7'
            and type(build.get('runner_dll_sha256')) is str
            and re.fullmatch(r'[0-9a-f]{64}', build['runner_dll_sha256']),
            'TC-incomplete build provenance changed')
    if raw is not None:
        require(build.get('input_sha256') == hashlib.sha256(raw).hexdigest(),
                'TC-incomplete input digest changed')
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(build.get('source_committed') is (not bool(dirty)),
            'TC-incomplete committed status changed')
    if committed:
        require(build['source_committed'] is True and not dirty,
                'TC-incomplete source remains provisional')
    for path, digest in build['source_sha256'].items():
        require(sha(ROOT / path) == digest,
                f'TC-incomplete source digest changed: {path}')
        if build['source_committed']:
            blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                                  capture_output=True, check=False)
            require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest,
                    f'TC-incomplete source not committed at capture: {path}')
    if directory is not None:
        require(sha(directory / 'bin/ResolverTcIncomplete.dll') == build['runner_dll_sha256'],
                'TC-incomplete runner DLL digest changed')


def negative_controls(first, second, inputs, build):
    def reject(label, reason, change):
        altered = copy.deepcopy(second)
        change(altered)
        try:
            compare(first, altered, inputs)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'TC-incomplete negative control accepted: {label}')

    def change_address(raw):
        marker = ipaddress.IPv4Address(inputs['address']).packed
        wire = bytes.fromhex(raw)
        require(wire.count(marker) == 1, 'TC-incomplete A control marker missing')
        return wire.replace(marker, ipaddress.IPv4Address('192.0.2.43').packed).hex()

    reject(CONTROLS[0], 'client response A answer', lambda row:
           row[1]['clients'][0].__setitem__('response_hex',
               change_address(row[1]['clients'][0]['response_hex'])))
    reject(CONTROLS[1], 'TCP peer response A answer', lambda row:
           row[1]['peers'][1].__setitem__('response_hex',
               change_address(row[1]['peers'][1]['response_hex'])))
    def change_header(raw, offset, value):
        wire = bytearray.fromhex(raw)
        wire[offset] = value
        return wire.hex()
    reject(CONTROLS[2], 'UDP TC or claimed answer', lambda row:
           row[1]['peers'][0].__setitem__('response_hex',
               change_header(row[1]['peers'][0]['response_hex'], 2, 0x81)))
    reject(CONTROLS[3], 'UDP TC or claimed answer', lambda row:
           row[1]['peers'][0].__setitem__('response_hex',
               change_header(row[1]['peers'][0]['response_hex'], 7, 0)))
    reject(CONTROLS[4], 'peer order or warm work', lambda row:
           row[1]['clients'][1].__setitem__('peer_requests', 1))
    reject(CONTROLS[5], 'loaded assembly digest', lambda row:
           row[0]['assemblies'][0].__setitem__('sha256', '0' * 64))
    try:
        compare(first, first, inputs)
    except ValueError as error:
        require('processes reused' in str(error),
                f'{CONTROLS[6]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'TC-incomplete negative control accepted: {CONTROLS[6]}')
    altered = copy.deepcopy(build)
    altered['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        check_build(altered)
    except ValueError as error:
        require('source digest changed' in str(error),
                f'{CONTROLS[7]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'TC-incomplete negative control accepted: {CONTROLS[7]}')
    reject(CONTROLS[8], 'UDP TC or claimed answer', lambda row:
           row[1]['peers'][0].__setitem__('parse_exception', 'System.FormatException'))
    def change_tcp_id(row):
        tcp = row[1]['peers'][1]
        for field in ('query_hex', 'response_hex'):
            wire = bytearray.fromhex(tcp[field])
            wire[:2] = ((int.from_bytes(wire[:2], 'big') + 1) & 0xffff).to_bytes(2, 'big')
            tcp[field] = wire.hex()
    reject(CONTROLS[9], 'TCP retry ID changed', change_tcp_id)


def read_trial(path):
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    require(len(lines) == 2, f'TC-incomplete raw trial incomplete: {path}')
    return lines


def validate_report(report, inputs_path):
    raw = inputs_path.read_bytes()
    inputs = json.loads(raw)
    check_inputs(inputs)
    check_build(report['fixture_build'], raw=raw, committed=True)
    require(report.get('case') == inputs['case']
            and report.get('scenario') == inputs['scenario']
            and report.get('input_sha256') == hashlib.sha256(raw).hexdigest()
            and report.get('loaded_assemblies') is not None
            and {row['identity']: row['sha256'] for row in report['loaded_assemblies']}
            == expected_assemblies(inputs)
            and len(report.get('process_ids', [])) == len(set(report['process_ids'])) == 2
            and report.get('controls_rejected') == list(CONTROLS),
            'TC-incomplete normalized report identity changed')
    result = report['result']
    require(result['client_rcodes'] == [0, 0]
            and result['client_addresses'] == [inputs['address']] * 2
            and result['client_ttls'] == [inputs['ttl']] * 2
            and result['peer_transports'] == ['udp', 'tcp']
            and result['peer_requests'] == [2, 0]
            and result['udp_tc'] is True
            and result['udp_incomplete'] is True
            and result['tcp_answer'] == inputs['address']
            and result['cache_answer'] == inputs['address']
            and result['cache_ttl'] == inputs['ttl']
            and result['late_udp_peer_request'] is False
            and result['late_tcp_peer_request'] is False
            and result['udp_parse_exception'] == 'System.IO.EndOfStreamException'
            and result['udp_tcp_id_same'] is True,
            'TC-incomplete normalized outcome changed')


def main(directory, inputs_path):
    raw = inputs_path.read_bytes()
    inputs = json.loads(raw)
    check_inputs(inputs)
    first = read_trial(directory / 'a/reference.jsonl')
    second = read_trial(directory / 'b/reference.jsonl')
    result, processes = compare(first, second, inputs)
    build = json.loads((directory / 'provenance.json').read_text())
    check_build(build, raw=raw, directory=directory)
    negative_controls(first, second, inputs, build)
    report = {'case': inputs['case'], 'scenario': inputs['scenario'],
              'input_sha256': build['input_sha256'],
              'fixture_build': build, 'process_ids': processes,
              'loaded_assemblies': first[0]['assemblies'],
              'result': result, 'controls_rejected': list(CONTROLS)}
    (directory / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    if build['source_committed']:
        validate_report(report, inputs_path)
    print('Original incomplete TC UDP/TCP fallback agreed across two independent processes; '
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
        path = args.report.parent / 'resolver-tc-incomplete-inputs.json'
        validate_report(json.loads(args.report.read_text()), path)
        print('Committed original TC-incomplete evidence verified offline.')
    else:
        require(args.run is not None and args.inputs is not None,
                'raw run and input path are required')
        main(args.run, args.inputs)
