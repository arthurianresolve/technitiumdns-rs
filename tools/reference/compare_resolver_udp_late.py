#!/usr/bin/env python3
"""Compare pinned original UDP wrong-ID and malformed-late injections."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import subprocess

from compare_policy_lists import read_capture, require
from policy_report_wire import read_name, record_sections, report_text


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-udp-late-inputs.json'
REFERENCE = ROOT / 'evidence/s05/resolver-udp-late-reference.json'
NORMAL_PEER_ID = 0x0100
NORMAL_WRONG_ID = 0x00ff
EXPECTED_INPUT = {
    'case': 'S05-SHARING-002', 'path': 'DnsServer UDP/Forwarder',
    'peer': '127.0.0.12:8854', 'listen': '127.0.0.1:54058',
    'udp_limit': 1232, 'first_id': 502, 'ttl': 60,
    'old_address': '192.0.2.1', 'fresh_address': '192.0.2.2',
    'client_timeout_ms': 2500, 'forwarder_timeout_ms': 4000,
    'observation_ms': 100, 'injection_gap_ms': 20,
    'scenarios': [
        {'id': 'S05-UDP-STALE-ID', 'name': 'late-id.example',
         'injections': ['full_wrong_id']},
        {'id': 'S05-UDP-STALE-MALFORMED', 'name': 'late-malformed.example',
         'injections': ['three_byte_wrong_id', 'one_byte']},
    ],
}
SOURCES = (
    'tools/reference/ResolverUdpLate/ResolverUdpLate.csproj',
    'tools/reference/ResolverUdpLate/Program.cs',
    'tools/reference/capture_resolver_udp_late.sh',
    'tools/reference/compare_resolver_udp_late.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-udp-late-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
CONTROLS = (
    'wrong-ID SERVFAIL diagnostic changed',
    'malformed injection removed',
    'wrong-ID relation changed',
    'early client reply introduced',
    'extra peer work introduced',
    'loaded assembly digest changed',
    'runner source digest changed',
    'reference process reused',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture():
    raw = INPUT.read_bytes()
    spec = json.loads(raw)
    require(spec == EXPECTED_INPUT, 'late-UDP input membership differs')
    return spec, raw


def question_wire(name):
    labels = b''.join(bytes([len(part)]) + part.encode('ascii')
                      for part in name.split('.'))
    return labels + b'\0\0\1\0\1'


def parsed(wire, name, ident, *, answer=None, ttl=None, udp_limit=1232):
    require(len(wire) >= 12, 'late-UDP DNS packet truncated')
    actual, flags, questions, answers, authorities, additionals = struct.unpack_from('!6H', wire)
    qname, end = read_name(wire, 12)
    require(actual == ident and qname == name and wire[12:end + 4] == question_wire(name)
            and questions == 1 and authorities == 0 and additionals == 1,
            'late-UDP DNS transaction or question differs')
    records, negative, options = record_sections(wire)
    require(not negative and len(options) == 1 and options[0].owner == ''
            and options[0].kind == 41 and options[0].dns_class == udp_limit
            and options[0].ttl == 0 and options[0].data == b'',
            'late-UDP OPT differs')
    if answer is None:
        require(flags == 0x0100 and answers == 0 and not records,
                'late-UDP query flags or answers differ')
        return {'id': ident, 'answer': None, 'ttl': None, 'rcode': 0}
    require(flags == 0x8180 and answers == len(records) == 1
            and records[0].owner == name and records[0].kind == 1
            and records[0].dns_class == 1 and len(records[0].data) == 4
            and str(ipaddress.IPv4Address(records[0].data)) == answer
            and (ttl is None or records[0].ttl == ttl),
            'late-UDP A answer, TTL or flags differ')
    return {'id': ident, 'answer': answer, 'ttl': records[0].ttl, 'rcode': 0}


def failure_reply(wire, name, ident, udp_limit):
    require(len(wire) >= 12, 'late-UDP failure packet truncated')
    actual, flags, questions, answers, authorities, additionals = struct.unpack_from('!6H', wire)
    qname, end = read_name(wire, 12)
    records, negative, options = record_sections(wire)
    require(actual == ident and flags == 0x8182 and questions == 1
            and answers == authorities == 0 and additionals == 1
            and qname == name and wire[12:end + 4] == question_wire(name)
            and not records and not negative and len(options) == 1
            and options[0].owner == '' and options[0].kind == 41
            and options[0].dns_class == udp_limit and options[0].ttl == 0,
            'late-UDP failure reply header or question differs')
    _, ede = report_text([], [(41, 0, options[0].data)])
    expected_ede = [
        {'code': 0, 'text': f'Resolver exception for {name}. A IN: '
                            'Invalid response was received: query ID mismatch.'},
        {'code': 13, 'text': f'{name}. A IN'},
    ]
    require(ede == expected_ede, 'late-UDP failure diagnostic differs')
    return {'id': ident, 'answer': None, 'ttl': None, 'rcode': 2, 'ede': ede}


def client_and_cache(row, spec, index, *, normalized):
    scenario = spec['scenarios'][index]
    name = scenario['name']
    client_id = spec['first_id'] + index
    before_release = index == 0
    require(row['client_reply_stage'] == ('before_correlated_release' if before_release
                                          else 'after_correlated_release')
            and row['client_reply_rcode'] == (2 if before_release else 0)
            and row['exception_category_observed'] is before_release,
            f'{scenario["id"]}: client reply stage or category differs')
    wire = bytes.fromhex(row['client_response_hex'])
    if before_release:
        reply = failure_reply(wire, name, client_id, spec['udp_limit'])
    else:
        reply = parsed(wire, name, client_id, answer=spec['fresh_address'],
                       ttl=spec['ttl'], udp_limit=spec['udp_limit'])
        reply['ede'] = []
    cache = row['cache_records']
    require(len(cache) == 1, f'{scenario["id"]}: direct cache cardinality differs')
    item = cache[0]
    expected_data = (f'FailureCache: ServerFailure; Other: Resolver exception for {name}. '
                     'A IN: Invalid response was received: query ID mismatch.'
                     if before_release else spec['fresh_address'])
    expected_ttl = 10 if before_release else 60
    require(item['owner'].rstrip('.').lower() == name and item['type'] == 1
            and item['data'] == expected_data and type(item['ttl']) is int
            and (item['ttl'] == expected_ttl if normalized
                 else expected_ttl - 2 <= item['ttl'] <= expected_ttl),
            f'{scenario["id"]}: direct cache record differs')
    return reply


def expected_client_query(spec, index):
    name = spec['scenarios'][index]['name']
    ident = spec['first_id'] + index
    question = question_wire(name)
    opt = struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, 0)
    return struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + question + opt


def verify_header(header, spec):
    require(header['path'] == spec['path'] and header['case_id'] == spec['case']
            and header['runtime'] == '10.0.16' and header['culture'] == 'en-US'
            and header['peer_observer_control'] is True
            and header['forwarder_peer'] == spec['peer']
            and header['observation_ms'] == spec['observation_ms'],
            'late-UDP reference provenance or observer differs')
    assemblies = header['assemblies']
    names = [item['identity'].split(', ', 1)[0] for item in assemblies]
    require(len(assemblies) == 3 and set(names) ==
            {'DnsServerCore', 'TechnitiumLibrary.Net', 'DnsServerCore.ApplicationCommon'},
            'late-UDP loaded assembly identities differ')
    build = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_bytes())
    common = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_bytes())
    expected = dict(build['build_sha256'])
    expected['DnsServerCore.ApplicationCommon'] = next(
        item['sha256'] for item in common['provenance']['assemblies']
        if item['identity'].startswith('DnsServerCore.ApplicationCommon, '))
    require(all(item['sha256'] == expected[item['identity'].split(', ', 1)[0]]
                for item in assemblies), 'late-UDP loaded assembly digest differs')


def verify_raw_trial(row, event, spec, index):
    scenario = spec['scenarios'][index]
    name = scenario['name']
    client_id = spec['first_id'] + index
    early = index == 0
    require(row['case'] == spec['case'] and row['scenario'] == scenario['id']
            and event == {'stage': 'before_correlated_release',
                          'scenario': scenario['id'],
                          'early_client_reply': early,
                          'early_peer_request': False}
            and row['early_client_reply'] is early
            and row['early_peer_request'] is False
            and row['late_client_reply'] is False
            and row['late_peer_request'] is False
            and row['peer_requests'] == 1,
            f'{scenario["id"]}: client timing or peer work differs')
    client_query = bytes.fromhex(row['client_query_hex'])
    require(client_query == expected_client_query(spec, index),
            f'{scenario["id"]}: client query differs')
    peer_query = bytes.fromhex(row['peer_query_hex'])
    peer_id = struct.unpack_from('!H', peer_query)[0]
    parsed(peer_query, name, peer_id, udp_limit=spec['udp_limit'])
    source, port = row['peer_requester'].rsplit(':', 1)
    require(source == '127.0.0.1' and port.isdecimal() and 0 < int(port) <= 65535,
            f'{scenario["id"]}: peer source differs')
    correct = bytes.fromhex(row['correct_peer_response_hex'])
    parsed(correct, name, peer_id, answer=spec['fresh_address'], ttl=spec['ttl'],
           udp_limit=spec['udp_limit'])
    injections = row['injections']
    require([item['kind'] for item in injections] == scenario['injections'],
            f'{scenario["id"]}: injection membership differs')
    wrong_id = (peer_id - 1) & 0xffff
    for item in injections:
        wire = bytes.fromhex(item['wire_hex'])
        if item['kind'] == 'full_wrong_id':
            parsed(wire, name, wrong_id, answer=spec['old_address'], ttl=spec['ttl'],
                   udp_limit=spec['udp_limit'])
        elif item['kind'] == 'three_byte_wrong_id':
            require(wire == struct.pack('!HB', wrong_id, 0xff),
                    'malformed wrong-ID injection differs')
        else:
            require(item['kind'] == 'one_byte' and wire == b'\xff',
                    'one-byte malformed injection differs')
    return client_and_cache(row, spec, index, normalized=False)


def normalize_row(row, spec, index):
    result = copy.deepcopy(row)
    peer_id = struct.unpack_from('!H', bytes.fromhex(result['peer_query_hex']))[0]
    wrong_id = (peer_id - 1) & 0xffff
    for field in ('peer_query_hex', 'correct_peer_response_hex'):
        result[field] = (struct.pack('!H', NORMAL_PEER_ID)
                         + bytes.fromhex(result[field])[2:]).hex()
    for injection in result['injections']:
        wire = bytes.fromhex(injection['wire_hex'])
        if len(wire) >= 2:
            require(struct.unpack_from('!H', wire)[0] == wrong_id,
                    'wrong-ID relation differs')
            injection['wire_hex'] = (struct.pack('!H', NORMAL_WRONG_ID) + wire[2:]).hex()
    result['peer_requester'] = '127.0.0.1:*'
    for record in result['cache_records']:
        record['ttl'] = 10 if index == 0 else 60
    return result


def validate_normalized(row, spec, index):
    scenario = spec['scenarios'][index]
    name = scenario['name']
    client_id = spec['first_id'] + index
    early = index == 0
    require(row['case'] == spec['case'] and row['scenario'] == scenario['id']
            and row['peer_requester'] == '127.0.0.1:*'
            and row['early_client_reply'] is early and row['early_peer_request'] is False
            and row['late_client_reply'] is False and row['late_peer_request'] is False
            and row['peer_requests'] == 1,
            f'{scenario["id"]}: normalized timing or peer work differs')
    require(bytes.fromhex(row['client_query_hex']) == expected_client_query(spec, index),
            f'{scenario["id"]}: normalized client query differs')
    parsed(bytes.fromhex(row['peer_query_hex']), name, NORMAL_PEER_ID,
           udp_limit=spec['udp_limit'])
    parsed(bytes.fromhex(row['correct_peer_response_hex']), name, NORMAL_PEER_ID,
           answer=spec['fresh_address'], ttl=spec['ttl'], udp_limit=spec['udp_limit'])
    require([item['kind'] for item in row['injections']] == scenario['injections'],
            f'{scenario["id"]}: normalized injection membership differs')
    for item in row['injections']:
        wire = bytes.fromhex(item['wire_hex'])
        if item['kind'] == 'full_wrong_id':
            parsed(wire, name, NORMAL_WRONG_ID, answer=spec['old_address'],
                   ttl=spec['ttl'], udp_limit=spec['udp_limit'])
        elif item['kind'] == 'three_byte_wrong_id':
            require(wire == struct.pack('!HB', NORMAL_WRONG_ID, 0xff),
                    'normalized malformed wrong-ID injection differs')
        else:
            require(item['kind'] == 'one_byte' and wire == b'\xff',
                    'normalized one-byte injection differs')
    return client_and_cache(row, spec, index, normalized=True)


def source_provenance(record):
    build = json.loads((record / 'provenance.json').read_bytes())
    commit = build['source_commit']
    require(len(commit) == 40 and bytes.fromhex(commit)
            and build['source_sha256'].keys() == set(SOURCES)
            and build['dotnet_sdk'] == '10.0.405'
            and build['technitium_library_commit'] == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and build['dns_server_commit'] == '9c16176002f17d88a255180d2668169411dc39e7'
            and len(build['runner_dll_sha256']) == 64,
            'late-UDP runner provenance differs')
    for path, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest
                and sha(ROOT / path) == digest,
                f'late-UDP runner source changed: {path}')
    require(build['runner_dll_sha256'] == sha(record / 'bin/ResolverUdpLate.dll'),
            'late-UDP runner DLL digest differs')
    return build


def compare(record, inputs):
    require(inputs == EXPECTED_INPUT, 'late-UDP frozen input differs')
    build = source_provenance(record)
    captures = [read_capture(record / f'reference-{suffix}.jsonl') for suffix in 'ab']
    first, second = captures
    require(type(first[0]['process']) is int and type(second[0]['process']) is int
            and first[0]['process'] != second[0]['process'],
            'late-UDP capture reused a process')
    for header, rows in captures:
        verify_header(header, inputs)
        require(len(rows) == 4, 'late-UDP trial count differs')
        for index in range(2):
            verify_raw_trial(rows[index * 2 + 1], rows[index * 2], inputs, index)
    require({key: value for key, value in first[0].items() if key != 'process'}
            == {key: value for key, value in second[0].items() if key != 'process'},
            'late-UDP process provenance differs')
    normalized = [normalize_row(first[1][index * 2 + 1], inputs, index)
                  for index in range(2)]
    other = [normalize_row(second[1][index * 2 + 1], inputs, index)
             for index in range(2)]
    require(normalized == other, 'late-UDP independent normalized observations differ')
    result = {'provenance': {key: value for key, value in first[0].items() if key != 'process'},
              'build': build, 'process_ids': [first[0]['process'], second[0]['process']],
              'rows': normalized,
              'comparison': [validate_normalized(row, inputs, i)
                             for i, row in enumerate(normalized)],
              'normalization': {'peer_id': 'verify raw relation then map current to 0100 and wrong to 00ff',
                                'peer_source_port': 'verify loopback port then replace with *',
                                'cache_ttl': 'bound to 8..10 or 58..60 then map to 10 or 60'},
              'input_sha256': sha(INPUT), 'controls_rejected': list(CONTROLS)}
    negative_controls(result, inputs)
    return result


def validate_report(report, inputs):
    require(inputs == EXPECTED_INPUT and report['input_sha256'] == sha(INPUT)
            and report['controls_rejected'] == list(CONTROLS)
            and report['normalization'] == {
                'peer_id': 'verify raw relation then map current to 0100 and wrong to 00ff',
                'peer_source_port': 'verify loopback port then replace with *',
                'cache_ttl': 'bound to 8..10 or 58..60 then map to 10 or 60'},
            'late-UDP stored input or controls differ')
    verify_header(report['provenance'], inputs)
    require(len(report['process_ids']) == 2
            and len(set(report['process_ids'])) == 2,
            'late-UDP stored process identity differs')
    require(report['build']['source_sha256'].keys() == set(SOURCES),
            'late-UDP stored source membership differs')
    for path, digest in report['build']['source_sha256'].items():
        commit = report['build']['source_commit']
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest
                and sha(ROOT / path) == digest,
                f'late-UDP stored runner source changed: {path}')
    require(len(report['rows']) == 2
            and report['comparison'] == [validate_normalized(row, inputs, i)
                                         for i, row in enumerate(report['rows'])],
            'late-UDP stored observations differ')
    negative_controls(report, inputs)


def negative_controls(report, inputs):
    def change_client_answer(bad):
        wire = bytes.fromhex(bad['rows'][0]['client_response_hex'])
        original = b'query ID mismatch.'
        changed = b'query ID mispatch.'
        require(wire.count(original) == 1, 'late-UDP control diagnostic marker differs')
        bad['rows'][0]['client_response_hex'] = wire.replace(original, changed).hex()

    def reject(label, reason, change):
        bad = copy.deepcopy(report)
        change(bad)
        try:
            validate_normalized(bad['rows'][0], inputs, 0)
            validate_normalized(bad['rows'][1], inputs, 1)
            require(bad['comparison'] == [validate_normalized(row, inputs, i)
                                          for i, row in enumerate(bad['rows'])],
                    'late-UDP normalized comparison differs')
            verify_header(bad['provenance'], inputs)
            require(len(set(bad['process_ids'])) == 2,
                    'late-UDP reference process reused')
            for path, digest in bad['build']['source_sha256'].items():
                blob = subprocess.run(['git', 'show', f"{bad['build']['source_commit']}:{path}"],
                                      cwd=ROOT, check=False, capture_output=True)
                require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest,
                        'late-UDP runner source digest changed')
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'late-UDP negative control accepted: {label}')

    reject(CONTROLS[0], 'failure diagnostic differs', change_client_answer)
    reject(CONTROLS[1], 'injection membership differs',
           lambda row: row['rows'][1]['injections'].pop())
    reject(CONTROLS[2], 'normalized malformed wrong-ID injection differs',
           lambda row: row['rows'][1]['injections'][0].__setitem__('wire_hex', '010000ff'))
    reject(CONTROLS[3], 'normalized timing or peer work differs',
           lambda row: row['rows'][0].__setitem__('early_client_reply', True))
    reject(CONTROLS[4], 'normalized timing or peer work differs',
           lambda row: row['rows'][0].__setitem__('peer_requests', 2))
    reject(CONTROLS[5], 'loaded assembly digest differs',
           lambda row: row['provenance']['assemblies'][0].__setitem__('sha256', '0' * 64))
    reject(CONTROLS[6], 'runner source digest changed',
           lambda row: row['build']['source_sha256'].__setitem__(SOURCES[0], '0' * 64))
    reject(CONTROLS[7], 'reference process reused',
           lambda row: row['process_ids'].__setitem__(1, row['process_ids'][0]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, nargs='?')
    parser.add_argument('inputs', type=Path, nargs='?')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    inputs, _raw = fixture()
    if args.report:
        require(args.run is None and args.inputs is None,
                'offline validation does not start a capture')
        validate_report(json.loads(args.report.read_bytes()), inputs)
        print('Pinned late-UDP reference evidence verified offline.')
        return
    require(args.run is not None and args.inputs == INPUT,
            'capture requires its frozen input path')
    report = compare(args.run, inputs)
    (args.run / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    validate_report(report, inputs)
    print(args.run / 'comparison.json')


if __name__ == '__main__':
    main()
