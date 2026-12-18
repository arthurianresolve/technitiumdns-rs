#!/usr/bin/env python3
"""Verify pinned original SOA and malformed-EDE negative-admission captures."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from compare_policy_lists import read_capture, require
from policy_report_wire import read_name, record_sections, report_text


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-negative-malformed-inputs.json'
REFERENCE = ROOT / 'evidence/s05/resolver-negative-malformed-reference.json'
SOURCES = (
    'tools/reference/ResolverNegativeMalformed/ResolverNegativeMalformed.csproj',
    'tools/reference/ResolverNegativeMalformed/Program.cs',
    'tools/reference/capture_resolver_negative_malformed.sh',
    'tools/reference/compare_resolver_negative_malformed.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-negative-malformed-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
EXPECTED_INPUT = {
    'case': 'S05-STALE-001', 'path': 'DnsServer UDP/Forwarder/CacheZoneManager',
    'peer': '127.0.0.12:8855', 'listen': '127.0.0.1:54059',
    'udp_limit': 1232, 'first_id': 6400, 'soa_ttl': 30, 'soa_minimum': 20,
    'client_timeout_ms': 1500, 'forwarder_timeout_ms': 1000,
    'observation_ms': 100,
    'scenarios': [
        {'id': 'S05-NEG-VALID', 'name': 'valid-negative.example',
         'soa_owner': 'example', 'ede': 'none'},
        {'id': 'S05-NEG-UNRELATED-SOA', 'name': 'unrelated-negative.example',
         'soa_owner': 'unrelated.test', 'ede': 'none'},
        {'id': 'S05-NEG-MALFORMED-EDE', 'name': 'malformed-negative.example',
         'soa_owner': 'example', 'ede': 'one_byte'},
    ],
}
CONTROLS = (
    'valid warm peer work introduced',
    'unrelated warm SOA owner changed',
    'malformed retry removed',
    'one-byte EDE value changed',
    'failure EDE diagnostic changed',
    'direct cache record removed',
    'loaded assembly digest changed',
    'runner source digest changed',
    'reference process reused',
)
PEER_COUNTS = (1, 0, 1, 0, 2, 0)
CLIENT_CODES = (3, 3, 3, 3, 2, 2)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def provenance(record):
    build = json.loads((record / 'provenance.json').read_bytes())
    commit = build['source_commit']
    require(len(commit) == 40 and bytes.fromhex(commit)
            and build['source_sha256'].keys() == set(SOURCES)
            and build['dotnet_sdk'] == '10.0.405'
            and build['technitium_library_commit'] == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and build['dns_server_commit'] == '9c16176002f17d88a255180d2668169411dc39e7'
            and build['runner_dll_sha256'] == sha(record / 'bin/ResolverNegativeMalformed.dll'),
            'negative-admission build provenance differs')
    for path, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest
                and sha(ROOT / path) == digest,
                f'negative-admission source changed: {path}')
    return build


def header_matches(header, inputs):
    require(header['path'] == inputs['path'] and header['case_id'] == inputs['case']
            and header['runtime'] == '10.0.16' and header['culture'] == 'en-US'
            and header['peer_observer_control'] is True
            and header['forwarder_peer'] == inputs['peer']
            and header['initial_cache_entries'] == 0
            and header['observation_ms'] == inputs['observation_ms'],
            'negative-admission reference header differs')
    assemblies = header['assemblies']
    names = [item['identity'].split(', ', 1)[0] for item in assemblies]
    require(len(assemblies) == 3 and set(names) ==
            {'DnsServerCore', 'TechnitiumLibrary.Net', 'DnsServerCore.ApplicationCommon'},
            'negative-admission loaded assembly identities differ')
    build = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_bytes())
    common = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_bytes())
    expected = dict(build['build_sha256'])
    expected['DnsServerCore.ApplicationCommon'] = next(
        item['sha256'] for item in common['provenance']['assemblies']
        if item['identity'].startswith('DnsServerCore.ApplicationCommon, '))
    require(all(item['sha256'] == expected[item['identity'].split(', ', 1)[0]]
                for item in assemblies), 'negative-admission loaded assembly digest differs')


def question_wire(name):
    labels = b''.join(bytes([len(part)]) + part.encode('ascii')
                      for part in name.split('.'))
    return labels + b'\0\0\1\0\1'


def packet(wire, name, ident, flags, authorities, additions):
    require(len(wire) >= 12, 'negative-admission packet truncated')
    actual, actual_flags, questions, answers, actual_auth, actual_add = struct.unpack_from('!6H', wire)
    qname, end = read_name(wire, 12)
    require(actual == ident and actual_flags == flags and questions == 1
            and answers == 0 and actual_auth == authorities and actual_add == additions
            and qname == name and wire[12:end + 4] == question_wire(name),
            'negative-admission transaction, flags or question differs')
    return record_sections(wire)


def opt_matches(options, limit, data):
    require(len(options) == 1 and options[0].owner == ''
            and options[0].kind == 41 and options[0].dns_class == limit
            and options[0].ttl == 0 and options[0].data == data,
            'negative-admission injected EDNS option differs')


def query(wire, name, ident, limit, edns):
    answers, authorities, options = packet(wire, name, ident, 0x0100, 0, int(edns))
    require(not answers and not authorities, 'negative-admission query sections differ')
    if edns:
        opt_matches(options, limit, b'')
    else:
        require(not options, 'negative-admission retry unexpectedly used EDNS')


def soa(wire, record, owner, ttl, minimum, *, normalized):
    require(record.owner == owner and record.kind == 6 and record.dns_class == 1
            and (record.ttl == ttl if normalized else ttl - 2 <= record.ttl <= ttl),
            'negative-admission SOA owner, class or TTL differs')
    primary, end = read_name(wire, record.offset)
    responsible, end = read_name(wire, end)
    require(primary == f'ns.{owner}' and responsible == f'hostmaster.{owner}'
            and end + 20 == record.offset + len(record.data)
            and struct.unpack_from('!5I', wire, end) == (1, 60, 60, 600, minimum),
            'negative-admission SOA RDATA differs')


def negative(wire, name, ident, owner, spec, *, malformed, normalized):
    answers, authorities, options = packet(wire, name, ident, 0x8183, 1, 1)
    require(not answers and len(authorities) == 1,
            'negative-admission NXDOMAIN sections differ')
    soa(wire, authorities[0], owner, spec['soa_ttl'], spec['soa_minimum'],
        normalized=normalized)
    opt_matches(options, spec['udp_limit'], b'\0\x0f\0\x01\0' if malformed else b'')
    return {'rcode': 3, 'soa_owner': owner, 'soa_ttl': authorities[0].ttl, 'ede': []}


def failure(wire, name, ident, spec):
    answers, authorities, options = packet(wire, name, ident, 0x8182, 0, 1)
    require(not answers and not authorities and len(options) == 1,
            'negative-admission SERVFAIL sections differ')
    opt = options[0]
    require(opt.owner == '' and opt.kind == 41 and opt.dns_class == spec['udp_limit']
            and opt.ttl == 0, 'negative-admission SERVFAIL OPT differs')
    _, ede = report_text([], [(41, 0, opt.data)])
    expected = [
        {'code': 23, 'text': f'IO error for {name}. A IN: '
                             'Unable to read beyond the end of the stream.'},
        {'code': 13, 'text': f'{name}. A IN'},
    ]
    require(ede == expected, 'negative-admission failure EDE differs')
    return {'rcode': 2, 'soa_owner': None, 'soa_ttl': None, 'ede': ede}


def cache_data(name, owner, failure_record):
    if failure_record:
        return (f'FailureCache: ServerFailure; NetworkError: IO error for {name}. '
                'A IN: Unable to read beyond the end of the stream.')
    return (f'NegativeCache: NxDomain; {owner + ".":<22}30        IN  SOA           '
            f'ns.{owner}. hostmaster.{owner}. 1 60 60 600 20')


def check_row(row, spec, index, *, normalized):
    scenario = spec['scenarios'][index // 2]
    name = scenario['name']
    phase = 'cold' if index % 2 == 0 else 'warm'
    client_id = spec['first_id'] + index
    require(row['case'] == spec['case'] and row['scenario'] == scenario['id']
            and row['phase'] == phase and row['client_rcode'] == CLIENT_CODES[index]
            and row['peer_requests'] == len(row['peer']) == PEER_COUNTS[index]
            and row['late_peer_request'] is False
            and row['cache_entries'] == index // 2 + 1,
            f'{scenario["id"]}/{phase}: peer work or cache count differs')
    query(bytes.fromhex(row['client_query_hex']), name, client_id,
          spec['udp_limit'], True)
    client_response = bytes.fromhex(row['client_response_hex'])
    if index < 4:
        result = negative(client_response, name, client_id, scenario['soa_owner'], spec,
                          malformed=False, normalized=normalized)
    else:
        result = failure(client_response, name, client_id, spec)
    peer_id = None
    for peer_index, exchange in enumerate(row['peer']):
        requester = exchange['requester']
        if normalized:
            require(requester == '127.0.0.1:*',
                    'negative-admission normalized peer source differs')
        else:
            source, port = requester.rsplit(':', 1)
            require(source == '127.0.0.1' and port.isdecimal()
                    and 0 < int(port) <= 65535,
                    'negative-admission raw peer source differs')
        peer_query = bytes.fromhex(exchange['query_hex'])
        ident = struct.unpack_from('!H', peer_query)[0]
        require(peer_id is None or peer_id == ident,
                'negative-admission retry transaction ID differs')
        peer_id = ident
        query(peer_query, name, ident, spec['udp_limit'],
              not (index == 4 and peer_index == 1))
        negative(bytes.fromhex(exchange['response_hex']), name, ident,
                 scenario['soa_owner'], spec,
                 malformed=index == 4, normalized=normalized)
    cache = row['cache_records']
    require(len(cache) == 1 and cache[0]['owner'].rstrip('.').lower() == name
            and cache[0]['type'] == 1
            and cache[0]['data'] == cache_data(name, scenario['soa_owner'], index >= 4),
            f'{scenario["id"]}/{phase}: direct cache record differs')
    ttl = 10 if index >= 4 else 20
    require(type(cache[0]['ttl']) is int
            and (cache[0]['ttl'] == ttl if normalized else ttl - 2 <= cache[0]['ttl'] <= ttl),
            f'{scenario["id"]}/{phase}: direct cache TTL differs')
    return {'scenario': scenario['id'], 'phase': phase, **result,
            'peer_requests': len(row['peer']), 'cache_entries': row['cache_entries'],
            'cache_kind': 'FailureCache' if index >= 4 else 'NegativeCache',
            'cache_ttl': cache[0]['ttl']}


def normalize(row, spec, index):
    normalized = copy.deepcopy(row)
    for exchange in normalized['peer']:
        for field in ('query_hex', 'response_hex'):
            wire = bytes.fromhex(exchange[field])
            exchange[field] = (b'\x01\0' + wire[2:]).hex()
        exchange['requester'] = '127.0.0.1:*'
    normalized['cache_records'][0]['ttl'] = 10 if index >= 4 else 20
    if index < 4:
        client_wire = bytearray.fromhex(normalized['client_response_hex'])
        authority = record_sections(client_wire)[1][0]
        struct.pack_into('!I', client_wire, authority.offset - 6, spec['soa_ttl'])
        normalized['client_response_hex'] = client_wire.hex()
    return normalized


def run(record):
    inputs = json.loads(INPUT.read_bytes())
    require(inputs == EXPECTED_INPUT, 'negative-admission frozen input differs')
    build = provenance(record)
    captures = [read_capture(record / f'reference-{suffix}.jsonl') for suffix in 'ab']
    require(type(captures[0][0]['process']) is int
            and type(captures[1][0]['process']) is int
            and captures[0][0]['process'] != captures[1][0]['process'],
            'negative-admission process reused')
    require({key: value for key, value in captures[0][0].items() if key != 'process'}
            == {key: value for key, value in captures[1][0].items() if key != 'process'},
            'negative-admission process provenance differs')
    for header, rows in captures:
        header_matches(header, inputs)
        require(len(rows) == 6, 'negative-admission row count differs')
        for index, row in enumerate(rows):
            check_row(row, inputs, index, normalized=False)
    first = [normalize(row, inputs, i) for i, row in enumerate(captures[0][1])]
    second = [normalize(row, inputs, i) for i, row in enumerate(captures[1][1])]
    require(first == second, 'negative-admission independent normalized observations differ')
    report = {
        'provenance': {key: value for key, value in captures[0][0].items() if key != 'process'},
        'build': build,
        'process_ids': [capture[0]['process'] for capture in captures],
        'rows': first,
        'comparison': [check_row(row, inputs, i, normalized=True)
                       for i, row in enumerate(first)],
        'normalization': {
            'peer_id': 'verify raw retry relation then map to 0100',
            'peer_source_port': 'verify loopback port then replace with *',
            'cache_ttl': 'bound to 18..20 or 8..10 then map to 20 or 10',
            'client_soa_ttl': 'bound to 28..30 then map to 30',
        },
        'input_sha256': sha(INPUT),
        'controls_rejected': list(CONTROLS),
    }
    negative_controls(report, inputs)
    (record / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    validate_report(report, inputs)
    print(record / 'comparison.json')


def validate_report(report, inputs):
    require(inputs == EXPECTED_INPUT and report['input_sha256'] == sha(INPUT)
            and report['controls_rejected'] == list(CONTROLS)
            and report['normalization'] == {
                'peer_id': 'verify raw retry relation then map to 0100',
                'peer_source_port': 'verify loopback port then replace with *',
                'cache_ttl': 'bound to 18..20 or 8..10 then map to 20 or 10',
                'client_soa_ttl': 'bound to 28..30 then map to 30',
            }, 'negative-admission stored inputs or controls differ')
    header_matches(report['provenance'], inputs)
    require(len(report['process_ids']) == 2
            and all(type(pid) is int for pid in report['process_ids'])
            and len(set(report['process_ids'])) == 2,
            'negative-admission stored process identity differs')
    build = report['build']
    require(build['source_sha256'].keys() == set(SOURCES)
            and build['dotnet_sdk'] == '10.0.405'
            and build['technitium_library_commit'] == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and build['dns_server_commit'] == '9c16176002f17d88a255180d2668169411dc39e7'
            and len(build['runner_dll_sha256']) == 64,
            'negative-admission stored build identity differs')
    for path, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f"{build['source_commit']}:{path}"],
                              cwd=ROOT, check=False, capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest
                and sha(ROOT / path) == digest,
                f'negative-admission stored source changed: {path}')
    require(len(report['rows']) == 6
            and report['comparison'] == [check_row(row, inputs, i, normalized=True)
                                         for i, row in enumerate(report['rows'])],
            'negative-admission stored comparison differs')
    negative_controls(report, inputs)


def negative_controls(report, inputs):
    def reject(label, reason, change):
        bad = copy.deepcopy(report)
        change(bad)
        try:
            observations = [check_row(row, inputs, i, normalized=True)
                            for i, row in enumerate(bad['rows'])]
            require(bad['comparison'] == observations,
                    'negative-admission normalized comparison differs')
            header_matches(bad['provenance'], inputs)
            require(len(set(bad['process_ids'])) == 2,
                    'negative-admission reference process reused')
            for path, digest in bad['build']['source_sha256'].items():
                blob = subprocess.run(['git', 'show', f"{bad['build']['source_commit']}:{path}"],
                                      cwd=ROOT, check=False, capture_output=True)
                require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest,
                        'negative-admission runner source digest changed')
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'negative-admission negative control accepted: {label}')

    def change_owner(bad):
        wire = bytearray.fromhex(bad['rows'][3]['client_response_hex'])
        authority_start = read_name(wire, 12)[1] + 4
        require(wire[authority_start:authority_start + 10] == b'\x09unrelated',
                'negative-admission owner control marker differs')
        wire[authority_start + 1] = ord('v')
        bad['rows'][3]['client_response_hex'] = wire.hex()

    def change_malformed_ede(bad):
        wire = bytearray.fromhex(bad['rows'][4]['peer'][0]['response_hex'])
        require(wire[-5:] == b'\0\x0f\0\x01\0',
                'negative-admission malformed control marker differs')
        wire[-1] = 1
        bad['rows'][4]['peer'][0]['response_hex'] = wire.hex()

    def change_failure_ede(bad):
        wire = bytes.fromhex(bad['rows'][4]['client_response_hex'])
        require(wire.count(b'Unable') == 1,
                'negative-admission failure control marker differs')
        bad['rows'][4]['client_response_hex'] = wire.replace(b'Unable', b'Enable').hex()

    reject(CONTROLS[0], 'peer work or cache count differs',
           lambda bad: bad['rows'][1].__setitem__('peer_requests', 1))
    reject(CONTROLS[1], 'SOA owner, class or TTL differs', change_owner)
    reject(CONTROLS[2], 'peer work or cache count differs',
           lambda bad: bad['rows'][4]['peer'].pop())
    reject(CONTROLS[3], 'injected EDNS option differs', change_malformed_ede)
    reject(CONTROLS[4], 'failure EDE differs', change_failure_ede)
    reject(CONTROLS[5], 'direct cache record differs',
           lambda bad: bad['rows'][0]['cache_records'].clear())
    reject(CONTROLS[6], 'loaded assembly digest differs',
           lambda bad: bad['provenance']['assemblies'][0].__setitem__('sha256', '0' * 64))
    reject(CONTROLS[7], 'runner source digest changed',
           lambda bad: bad['build']['source_sha256'].__setitem__(SOURCES[0], '0' * 64))
    reject(CONTROLS[8], 'reference process reused',
           lambda bad: bad['process_ids'].__setitem__(1, bad['process_ids'][0]))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, nargs='?')
    parser.add_argument('inputs', type=Path, nargs='?')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    inputs = json.loads(INPUT.read_bytes())
    require(inputs == EXPECTED_INPUT, 'negative-admission frozen input differs')
    if args.report:
        require(args.run is None and args.inputs is None,
                'offline validation does not start a capture')
        validate_report(json.loads(args.report.read_bytes()), inputs)
        print('Pinned negative-admission reference evidence verified offline.')
    else:
        require(args.run is not None and args.inputs == INPUT,
                'negative-admission capture input path differs')
        run(args.run)
