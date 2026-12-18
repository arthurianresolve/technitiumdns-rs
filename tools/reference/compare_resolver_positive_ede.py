#!/usr/bin/env python3
"""Compare pinned original positive A, valid EDE and short EDE cache trials."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from compare_policy_lists import read_capture, require
from policy_report_wire import read_name, record_sections


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-positive-ede-inputs.json'
SOURCES = (
    'tools/reference/ResolverPositiveEde/ResolverPositiveEde.csproj',
    'tools/reference/ResolverPositiveEde/Program.cs',
    'tools/reference/capture_resolver_positive_ede.sh',
    'tools/reference/compare_resolver_positive_ede.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-positive-ede-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
CONTROLS = (
    'baseline warm peer work changed',
    'valid EDE client result changed',
    'short EDE retry work changed',
    'direct cache record changed',
    'injected EDE bytes changed',
    'loaded assembly digest changed',
    'runner source digest changed',
    'reference process reused',
)
PEER_COUNTS = (1, 0, 1, 0, 2, 0)
CLIENT_CODES = (0, 0, 0, 0, 2, 2)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def expected_assemblies():
    s00 = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_bytes())
    s04 = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_bytes())
    rows = {row['identity'].split(', ', 1)[0]: row
            for row in s04['provenance']['assemblies']}
    require(rows['DnsServerCore']['sha256'] == s00['build_sha256']['DnsServerCore']
            and rows['TechnitiumLibrary.Net']['sha256']
            == s00['build_sha256']['TechnitiumLibrary.Net'],
            'positive-EDE S00/S04 reference digest differs')
    return [rows[name] for name in ('DnsServerCore', 'TechnitiumLibrary.Net',
                                    'DnsServerCore.ApplicationCommon')]


def validate_header(header, spec):
    require(header.get('runtime') == '10.0.16'
            and header.get('culture') == 'en-US'
            and header.get('path') == spec['path']
            and header.get('case_id') == spec['case']
            and header.get('peer_observer_control') is True
            and header.get('forwarder_peer') == spec['peer']
            and header.get('initial_cache_entries') == 0
            and header.get('observation_ms') == spec['observation_ms']
            and header.get('assemblies') == expected_assemblies(),
            'positive-EDE reference header or assembly differs')


def validate_source(source, folder=None):
    commit = source.get('source_commit')
    digests = source.get('source_sha256')
    require(type(commit) is str and len(commit) == 40
            and type(digests) is dict and set(digests) == set(SOURCES)
            and source.get('dotnet_sdk') == '10.0.405'
            and source.get('technitium_library_commit') == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and source.get('dns_server_commit') == '9c16176002f17d88a255180d2668169411dc39e7'
            and type(source.get('runner_dll_sha256')) is str
            and len(source['runner_dll_sha256']) == 64,
            'positive-EDE source identity differs')
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=ROOT, capture_output=True, check=False).returncode == 0,
            'positive-EDE source commit is not an ancestor')
    for path in SOURCES:
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digests[path]
                and sha(ROOT / path) == digests[path],
                f'positive-EDE source digest differs: {path}')
    if folder is not None:
        require(source['runner_dll_sha256'] == sha(folder / 'bin/ResolverPositiveEde.dll'),
                'positive-EDE runner DLL digest differs')


def sections(wire, name, ident, response):
    require(len(wire) >= 12, 'positive-EDE packet too short')
    got_id, flags, questions, answers, authorities, additions = struct.unpack_from('!6H', wire)
    qname, end = read_name(wire, 12)
    require(got_id == ident and bool(flags & 0x8000) == response
            and questions == 1 and qname == name
            and wire[end:end + 4] == b'\0\1\0\1',
            'positive-EDE transaction or question differs')
    records = record_sections(wire)
    require(len(records[0]) == answers and len(records[1]) == authorities
            and len(records[2]) == additions,
            'positive-EDE record-section counts differ')
    return flags, records


def ede_options(records):
    options = []
    for record in records:
        require(record.owner == '' and record.kind == 41
                and record.dns_class == 1232 and record.ttl == 0,
                'positive-EDE OPT identity differs')
        data = record.data
        offset = 0
        while offset < len(data):
            require(offset + 4 <= len(data), 'positive-EDE option header incomplete')
            code, length = struct.unpack_from('!HH', data, offset)
            offset += 4
            require(offset + length <= len(data), 'positive-EDE option payload incomplete')
            value = data[offset:offset + length]
            offset += length
            if code == 15:
                options.append({'length': length,
                                'code': int.from_bytes(value[:2], 'big') if length >= 2 else None,
                                'text': value[2:].decode('utf-8', errors='replace')
                                        if length >= 2 else None})
    return options


def query(wire, name, ident, limit):
    flags, (answers, authorities, additional) = sections(wire, name, ident, False)
    require(flags == 0x0100 and not answers and not authorities
            and len(additional) <= 1,
            'positive-EDE query differs')
    if additional:
        opt = additional[0]
        require(opt.owner == '' and opt.kind == 41 and opt.dns_class == limit
                and opt.ttl == 0 and not opt.data,
                'positive-EDE query OPT differs')
    return bool(additional)


def typed_response(wire, name, ident, spec):
    flags, (answers, authorities, additional) = sections(wire, name, ident, True)
    require(not authorities and len(answers) <= 1 and len(additional) <= 1,
            'positive-EDE client response sections differ')
    address, ttl = None, None
    if answers:
        record = answers[0]
        require(record.owner == name and record.kind == 1 and record.dns_class == 1
                and len(record.data) == 4
                and '.'.join(map(str, record.data)) == spec['answer_address']
                and 0 <= record.ttl <= spec['answer_ttl'],
                'positive-EDE client A differs')
        address, ttl = spec['answer_address'], record.ttl
    return {'id': ident, 'flags': flags, 'rcode': flags & 0xf,
            'answer': address, 'answer_ttl': ttl,
            'edns_present': bool(additional), 'ede': ede_options(additional)}


def injected_response(wire, name, ident, spec, mode):
    result = typed_response(wire, name, ident, spec)
    require(result['rcode'] == 0 and result['answer_ttl'] == spec['answer_ttl']
            and result['edns_present'], 'positive-EDE injected A differs')
    expected = {'none': [], 'valid': [{'length': 2, 'code': 0, 'text': ''}],
                'one_byte': [{'length': 1, 'code': None, 'text': None}]}[mode]
    require(result['ede'] == expected, 'positive-EDE injected option differs')
    return result


def typed_row(row, scenario, phase, ident, spec):
    name = scenario['name']
    require(row['case'] == spec['case'] and row['scenario'] == scenario['id']
            and row['phase'] == phase and row['peer_requests'] == len(row['peer'])
            and 0 <= row['peer_requests'] <= 3
            and row['late_peer_request'] is False
            and type(row['cache_entries']) is int
            and 0 <= row['cache_entries'] <= len(spec['scenarios']),
            'positive-EDE scenario or peer-work count differs')
    require(query(bytes.fromhex(row['client_query_hex']), name, ident,
                  spec['udp_limit']),
            'positive-EDE client query lost EDNS')
    client = typed_response(bytes.fromhex(row['client_response_hex']), name, ident, spec)
    peer_rows = []
    for exchange in row['peer']:
        host, port = exchange['requester'].rsplit(':', 1)
        require(host == '127.0.0.1' and port.isdecimal() and 0 < int(port) <= 65535,
                'positive-EDE peer endpoint differs')
        peer_query = bytes.fromhex(exchange['query_hex'])
        peer_id = struct.unpack_from('!H', peer_query)[0]
        edns = query(peer_query, name, peer_id, spec['udp_limit'])
        injected = injected_response(bytes.fromhex(exchange['response_hex']), name,
                                     peer_id, spec, scenario['ede'])
        peer_rows.append({'query_edns': edns, 'injected_ede': injected['ede']})
    cache = row['cache_records']
    require(type(cache) is list and len(cache) <= 1,
            'positive-EDE direct cache row count differs')
    for record in cache:
        require(record['owner'].rstrip('.').lower() == name
                and record['type'] == 1
                and type(record['ttl']) is int and 0 <= record['ttl'] <= spec['answer_ttl']
                and type(record['data']) is str,
                'positive-EDE direct cache record differs')
    return {'scenario': scenario['id'], 'phase': phase, 'client': client,
            'peer_requests': row['peer_requests'], 'peer': peer_rows,
            'cache_entries': row['cache_entries'], 'cache_records': cache,
            'late_peer_request': False}


def canonical(rows):
    result = copy.deepcopy(rows)
    for row in result:
        ttl = row['client']['answer_ttl']
        if ttl is not None and 28 <= ttl <= 30:
            row['client']['answer_ttl'] = 30
        for record in row['cache_records']:
            if 28 <= record['ttl'] <= 30:
                record['ttl'] = 30
            elif 8 <= record['ttl'] <= 10:
                record['ttl'] = 10
    return result


def measured_row(row, scenario, index, spec):
    client = row['client']
    name = scenario['name']
    positive = index < 4
    require(row['peer_requests'] == PEER_COUNTS[index]
            and row['cache_entries'] == index // 2 + 1
            and client['rcode'] == CLIENT_CODES[index]
            and client['flags'] == (0x8180 if positive else 0x8182)
            and client['edns_present'] is True,
            'positive-EDE measured client or peer work differs')
    if positive:
        require(client['answer'] == spec['answer_address']
                and type(client['answer_ttl']) is int
                and 28 <= client['answer_ttl'] <= spec['answer_ttl']
                and client['ede'] == (
                    [{'length': 2, 'code': 0, 'text': ''}] if index == 2 else []),
                'positive-EDE measured A or valid diagnostic differs')
    else:
        diagnostic = f'IO error for {name}. A IN: Unable to read beyond the end of the stream.'
        require(client['answer'] is None and client['answer_ttl'] is None
                and client['ede'] == [
                    {'length': len(diagnostic.encode()) + 2, 'code': 23, 'text': diagnostic},
                    {'length': len(f'{name}. A IN'.encode()) + 2,
                     'code': 13, 'text': f'{name}. A IN'},
                ], 'positive-EDE measured failure diagnostic differs')
    require([peer['query_edns'] for peer in row['peer']]
            == ([True, False] if index == 4 else [True] if index in (0, 2) else []),
            'positive-EDE measured peer retry EDNS differs')
    cache = row['cache_records']
    require(len(cache) == 1 and cache[0]['owner'].rstrip('.').lower() == name
            and cache[0]['type'] == 1
            and (8 <= cache[0]['ttl'] <= 10 if not positive
                 else 28 <= cache[0]['ttl'] <= spec['answer_ttl'])
            and cache[0]['data'] == (
                f'FailureCache: ServerFailure; NetworkError: IO error for {name}. '
                'A IN: Unable to read beyond the end of the stream.'
                if not positive else spec['answer_address']),
            'positive-EDE measured direct cache record differs')


def validate_pair(report, spec):
    require(report.get('case') == spec['case']
            and report.get('input_sha256') == sha(INPUT)
            and report.get('controls_rejected') == list(CONTROLS)
            and type(report.get('process_ids')) is list
            and len(report['process_ids']) == 2
            and all(type(pid) is int and pid > 0 for pid in report['process_ids'])
            and report['process_ids'][0] != report['process_ids'][1],
            'positive-EDE report identity or process independence differs')
    validate_header(report['provenance'], spec)
    validate_source(report['build'])
    first, second = report['first_rows'], report['second_rows']
    require(len(first) == len(second) == 2 * len(spec['scenarios']),
            'positive-EDE report row count differs')
    for rows in (first, second):
        for index, row in enumerate(rows):
            scenario = spec['scenarios'][index // 2]
            phase = 'cold' if index % 2 == 0 else 'warm'
            require(row['scenario'] == scenario['id'] and row['phase'] == phase
                    and row['client']['id'] == spec['first_id'] + index
                    and row['peer_requests'] == len(row['peer'])
                    and all(peer['injected_ede'] == {
                        'none': [],
                        'valid': [{'length': 2, 'code': 0, 'text': ''}],
                        'one_byte': [{'length': 1, 'code': None, 'text': None}],
                    }[scenario['ede']] for peer in row['peer']),
                    'positive-EDE typed row identity differs')
            measured_row(row, scenario, index, spec)
    require(canonical(first) == canonical(second)
            and report['comparison'] == canonical(first),
            'positive-EDE independent typed observations differ')


def controls(report, spec):
    edits = (
        (CONTROLS[0], 'typed row identity differs', lambda row: row['second_rows'][1].__setitem__(
            'peer_requests', (row['second_rows'][1]['peer_requests'] + 1) % 4)),
        (CONTROLS[1], 'measured client or peer work differs', lambda row: row['second_rows'][2]['client'].__setitem__(
            'rcode', (row['second_rows'][2]['client']['rcode'] + 1) % 16)),
        (CONTROLS[2], 'typed row identity differs', lambda row: row['second_rows'][4].__setitem__(
            'peer_requests', (row['second_rows'][4]['peer_requests'] + 1) % 4)),
        (CONTROLS[3], 'measured direct cache record differs', lambda row: row['second_rows'][0].__setitem__(
            'cache_records', [] if row['second_rows'][0]['cache_records'] else
            [{'owner': 'changed', 'type': 1, 'ttl': 0, 'data': 'changed'}])),
        (CONTROLS[4], 'typed row identity differs', lambda row: row['second_rows'][2]['peer'][0].__setitem__(
            'injected_ede', [{'length': 2, 'code': 1, 'text': ''}])),
        (CONTROLS[7], 'process independence differs', lambda row: row['process_ids'].__setitem__(1, row['process_ids'][0])),
    )
    for label, reason, change in edits:
        altered = copy.deepcopy(report)
        change(altered)
        try:
            validate_pair(altered, spec)
        except ValueError as error:
            require(reason in str(error),
                    f'{label} rejected for wrong reason: {error}')
            continue
        raise ValueError(f'positive-EDE control accepted: {label}')
    bad = copy.deepcopy(report)
    bad['provenance']['assemblies'][0]['sha256'] = '0' * 64
    try:
        validate_pair(bad, spec)
    except ValueError as error:
        require('assembly differs' in str(error),
                f'{CONTROLS[5]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'positive-EDE control accepted: {CONTROLS[5]}')
    bad = copy.deepcopy(report)
    bad['build']['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        validate_pair(bad, spec)
    except ValueError as error:
        require('source digest differs' in str(error),
                f'{CONTROLS[6]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'positive-EDE control accepted: {CONTROLS[6]}')
    return list(CONTROLS)


def capture(folder, spec):
    build = json.loads((folder / 'provenance.json').read_bytes())
    validate_source(build, folder)
    captures = [read_capture(folder / f'reference-{side}.jsonl') for side in 'ab']
    require(all(type(header.get('process')) is int and header['process'] > 0
                for header, _ in captures)
            and captures[0][0]['process'] != captures[1][0]['process'],
            'positive-EDE capture reused process')
    for header, rows in captures:
        validate_header(header, spec)
        require(len(rows) == 2 * len(spec['scenarios']),
                'positive-EDE capture row count differs')
    require({key: value for key, value in captures[0][0].items() if key != 'process'}
            == {key: value for key, value in captures[1][0].items() if key != 'process'},
            'positive-EDE loaded process provenance differs')
    typed = []
    for _, rows in captures:
        typed.append([typed_row(row, spec['scenarios'][index // 2],
                                'cold' if index % 2 == 0 else 'warm',
                                spec['first_id'] + index, spec)
                      for index, row in enumerate(rows)])
    report = {'case': spec['case'], 'input_sha256': sha(INPUT),
              'provenance': {key: value for key, value in captures[0][0].items()
                             if key != 'process'},
              'build': build,
              'process_ids': [capture[0]['process'] for capture in captures],
              'first_rows': typed[0], 'second_rows': typed[1],
              'comparison': canonical(typed[0]),
              'normalization': {'peer_id_and_port': 'verify raw transaction and loopback port; omit',
                                'cache_ttl': 'retain both exact values; canonicalize 28..30 to 30 and 8..10 to 10',
                                'client_a_ttl': 'retain both exact values; canonicalize 28..30 to 30'},
              'controls_rejected': list(CONTROLS)}
    validate_pair(report, spec)
    controls(report, spec)
    (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def validate_report(path):
    spec = json.loads(INPUT.read_bytes())
    report = json.loads(Path(path).read_bytes())
    validate_pair(report, spec)
    controls(report, spec)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', nargs='?', type=Path)
    parser.add_argument('inputs', nargs='?', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.report:
        validate_report(args.report)
        print('Positive-EDE original report verified offline.')
        return
    require(args.folder and args.inputs and args.inputs.resolve() == INPUT,
            'positive-EDE comparison requires run folder and frozen inputs')
    report = capture(args.folder, json.loads(INPUT.read_bytes()))
    print(args.folder / 'comparison.json')
    print(f'{len(report["controls_rejected"])} positive-EDE controls rejected')


if __name__ == '__main__':
    main()
