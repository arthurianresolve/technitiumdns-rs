#!/usr/bin/env python3
"""Compare two isolated pinned-original oversized EDE forwarding observations."""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from compare_policy_lists import read_capture, require
from policy_report_wire import read_name, record_sections


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-multi-ede-bound-inputs.json'
SOURCES = (
    'tools/reference/ResolverMultiEdeBound/ResolverMultiEdeBound.csproj',
    'tools/reference/ResolverMultiEdeBound/Program.cs',
    'tools/reference/capture_resolver_multi_ede_bound.sh',
    'tools/reference/compare_resolver_multi_ede_bound.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-multi-ede-bound-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
    'evidence/s04/forwarding-reference.json',
)
EXPECTED_INPUT = {
    'case': 'S05-MULTI-EDE-BOUND',
    'path': 'DnsServer/AdvancedForwardingApp/ConcurrentConditionalForwarderResolveAsync/TCP',
    'server': '127.0.0.1:54060', 'client_source': '127.0.0.31',
    'peers': ['127.0.0.11:8856', '127.0.0.12:8857'],
    'name': 'oversized-ede.lab.example', 'query_id': 6450, 'udp_limit': 1232,
    'ede_codes': [22, 23], 'ede_text_bytes': 40960,
    'first_reply_hold_ms': 50, 'observation_ms': 100,
    'client_timeout_ms': 6000, 'forwarder_timeout_ms': 1500,
}
CONTROLS = (
    'peer EDE payload changed', 'second peer observation removed',
    'client timeout changed', 'server overflow category changed',
    'loaded assembly digest changed', 'runner source digest changed',
    'reference process reused', 'namespace isolation removed',
)
EXPECTED_CLIENT = {
    'kind': 'timeout', 'rcode': None, 'truncation': None, 'ede': [],
    'error_category': 'OperationCanceledException',
    'wire_bytes': None, 'wire_sha256': None,
}
EXPECTED_SERVER_EXCEPTION = {
    'category': 'System.OverflowException',
    'serialization_site': 'DnsResourceRecordData.WriteTo:104',
    'tcp_site': 'DnsDatagram.WriteToTcpAsync:1144',
    'server_site': 'DnsServer.ProcessStreamRequestAsync:2336',
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def expected_assemblies():
    pins = json.loads((ROOT / SOURCES[7]).read_bytes())['build_sha256']
    common = json.loads((ROOT / SOURCES[8]).read_bytes())['provenance']['assemblies']
    app = json.loads((ROOT / SOURCES[9]).read_bytes())['provenance']['assemblies']
    return {
        'DnsServerCore': pins['DnsServerCore'],
        'TechnitiumLibrary.Net': pins['TechnitiumLibrary.Net'],
        'DnsServerCore.ApplicationCommon': next(
            row['sha256'] for row in common
            if row['identity'].startswith('DnsServerCore.ApplicationCommon, ')),
        'AdvancedForwardingApp': next(
            row['sha256'] for row in app
            if row['identity'].startswith('AdvancedForwardingApp, ')),
    }


def input_spec():
    inputs = json.loads(INPUT.read_bytes())
    require(inputs == EXPECTED_INPUT, 'multi-EDE frozen input differs')
    return inputs


def build_provenance(build, *, record=None):
    commit = build['source_commit']
    require(len(commit) == 40 and bytes.fromhex(commit)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False, capture_output=True).returncode == 0
            and set(build['source_sha256']) == set(SOURCES)
            and build['dotnet_sdk'] == '10.0.405'
            and build['technitium_library_commit'] == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and build['dns_server_commit'] == '9c16176002f17d88a255180d2668169411dc39e7'
            and build['app_dll_sha256'] == expected_assemblies()['AdvancedForwardingApp']
            and len(build['runner_dll_sha256']) == 64
            and bytes.fromhex(build['runner_dll_sha256']),
            'multi-EDE pinned build provenance differs')
    if record is not None:
        require(build['runner_dll_sha256'] == sha(record / 'bin/ResolverMultiEdeBound.dll')
                and build['app_dll_sha256'] == sha(record / 'app/AdvancedForwardingApp.dll'),
                'multi-EDE executed DLL digest differs')
    for path, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digest
                and sha(ROOT / path) == digest,
                f'multi-EDE source changed: {path}')


def header_matches(header, inputs):
    require(type(header['process']) is int and header['process'] > 0
            and header['runtime'] == '10.0.16'
            and header['culture'] == 'en-US'
            and header['case_id'] == inputs['case']
            and header['path'] == inputs['path']
            and header['netns'].startswith('net:[')
            and header['parent_netns'].startswith('net:[')
            and header['netns'] != header['parent_netns'],
            'multi-EDE process, namespace or runtime differs')
    loaded = {row['identity'].split(', ', 1)[0]: row['sha256']
              for row in header['assemblies']}
    require(len(header['assemblies']) == 4 and loaded == expected_assemblies(),
            'multi-EDE loaded assembly identity or digest differs')


def question(wire, name):
    require(len(wire) >= 12, 'multi-EDE DNS header truncated')
    ident, flags, questions, answers, authorities, additions = struct.unpack_from('!6H', wire)
    qname, end = read_name(wire, 12)
    require(qname == name and questions == 1 and wire[end:end + 4] == b'\0\1\0\1',
            'multi-EDE DNS question differs')
    return ident, flags, answers, authorities, additions


def ede_options(data):
    result = []
    position = 0
    while position < len(data):
        require(position + 4 <= len(data), 'multi-EDE OPT option header truncated')
        code, length = struct.unpack_from('!HH', data, position)
        position += 4
        payload = data[position:position + length]
        require(len(payload) == length, 'multi-EDE OPT option data truncated')
        position += length
        if code == 15:
            require(len(payload) >= 2, 'multi-EDE EDE code truncated')
            info = struct.unpack_from('!H', payload)[0]
            text = payload[2:]
            result.append({'code': info, 'text_bytes': len(text),
                           'text_sha256': hashlib.sha256(text).hexdigest()})
        else:
            result.append({'option': code, 'bytes': len(payload),
                           'sha256': hashlib.sha256(payload).hexdigest()})
    return result


def project(row, inputs):
    require(row['case'] == inputs['case']
            and row['route'] == [f'Tcp:{peer}' for peer in inputs['peers']]
            and type(row['late_peer_connection']) is bool
            and len(row['late_peer_data']) == 2,
            'multi-EDE selected route or peer observation differs')
    client_query = bytes.fromhex(row['client_query_hex'])
    ident, flags, answers, authorities, additions = question(client_query, inputs['name'])
    require((ident, flags, answers, authorities, additions) ==
            (inputs['query_id'], 0x0100, 0, 0, 1),
            'multi-EDE client query changed')
    _, _, client_opts = record_sections(client_query)
    require(len(client_opts) == 1 and client_opts[0].kind == 41
            and client_opts[0].dns_class == inputs['udp_limit']
            and client_opts[0].data == b'',
            'multi-EDE client OPT changed')

    queries = row['peer_queries']
    replies = row['peer_replies']
    require(len(queries) == len(replies) == 2,
            'multi-EDE peer query or reply missing')
    peers = []
    for index, (query_row, reply_row) in enumerate(zip(queries, replies)):
        peer = inputs['peers'][index]
        source, port = query_row['source'].rsplit(':', 1)
        require(source.startswith('127.') and port.isdecimal() and 0 < int(port) <= 65535
                and query_row['peer'] == reply_row['peer'] == peer,
                'multi-EDE peer endpoint differs')
        query_wire = bytes.fromhex(query_row['query_hex'])
        query_id, query_flags, answer_count, authority_count, additional_count = question(
            query_wire, inputs['name'])
        require(query_id == query_row['query_id'] and query_flags & 0x8000 == 0
                and answer_count == authority_count == 0
                and additional_count in (0, 1),
                'multi-EDE peer query differs')
        reply_wire = bytes.fromhex(reply_row['response_hex'])
        reply_id, reply_flags, answer_count, authority_count, additional_count = question(
            reply_wire, inputs['name'])
        require((reply_id, reply_flags, answer_count, authority_count, additional_count) ==
                (query_id, 0x8182, 0, 0, 1),
                'multi-EDE synthetic peer reply changed')
        answers, authorities, options = record_sections(reply_wire)
        require(not answers and not authorities and len(options) == 1
                and options[0].owner == '' and options[0].kind == 41
                and options[0].dns_class == inputs['udp_limit'],
                'multi-EDE synthetic peer OPT changed')
        ede = ede_options(options[0].data)
        prefix = f'peer-{index}:'.encode()
        text = prefix + bytes((ord('A') + index,)) * (inputs['ede_text_bytes'] - len(prefix))
        require(ede == [{'code': inputs['ede_codes'][index], 'text_bytes': len(text),
                         'text_sha256': hashlib.sha256(text).hexdigest()}],
                'multi-EDE synthetic peer EDE changed')
        peers.append({'peer': peer, 'query_bytes': len(query_wire),
                      'reply_bytes': len(reply_wire), 'ede': ede})

    client = row['client']
    require(client['kind'] in ('response', 'eof', 'error', 'timeout'),
            'multi-EDE client outcome category differs')
    wire_hex = client['response_hex']
    client_projection = {key: client[key] for key in ('kind', 'rcode', 'truncation',
                                                      'ede', 'error_category')}
    client_projection['wire_bytes'] = None
    client_projection['wire_sha256'] = None
    if wire_hex is not None:
        wire = bytes.fromhex(wire_hex)
        client_projection['wire_bytes'] = len(wire)
        client_projection['wire_sha256'] = hashlib.sha256(wire).hexdigest()
        if client['kind'] == 'response':
            reply_id, reply_flags, _, _, _ = question(wire, inputs['name'])
            require(reply_id == inputs['query_id'] and reply_flags & 0x8000,
                    'multi-EDE client response ID or QR differs')
            _, _, options = record_sections(wire)
            actual_ede = [item for record in options if record.kind == 41
                          for item in ede_options(record.data)]
            require(client['rcode'] == reply_flags & 15
                    and client['truncation'] == bool(reply_flags & 0x0200)
                    and client['ede'] == actual_ede,
                    'multi-EDE client typed wire outcome differs')
    else:
        require(client['kind'] != 'response' and client['rcode'] is None
                and client['truncation'] is None and client['ede'] == [],
                'multi-EDE missing client response wire differs')
    return {'peer': peers, 'client': client_projection,
            'late_peer_connection': row['late_peer_connection'],
            'late_peer_data': row['late_peer_data']}


def expected_peers(inputs):
    result = []
    for index, peer in enumerate(inputs['peers']):
        prefix = f'peer-{index}:'.encode()
        text = prefix + bytes((ord('A') + index,)) * (inputs['ede_text_bytes'] - len(prefix))
        result.append({'peer': peer, 'query_bytes': 54, 'reply_bytes': 41020,
                       'ede': [{'code': inputs['ede_codes'][index], 'text_bytes': len(text),
                                'text_sha256': hashlib.sha256(text).hexdigest()}]})
    return result


def server_log(record, capture):
    paths = list((record / f'config-{capture}' / 'logs').glob('*.log'))
    require(len(paths) == 1, 'multi-EDE original server log missing')
    data = paths[0].read_text()
    require(data.count('System.OverflowException:') == 1
            and 'DnsResourceRecordData.WriteTo(Stream s, List`1 domainEntries)'
                in data and 'DnsResourceRecordData.cs:line 104' in data
            and 'DnsDatagram.WriteToTcpAsync(Stream s, MemoryStream sharedBuffer'
                in data and 'DnsDatagram.cs:line 1144' in data
            and 'DnsServer.ProcessStreamRequestAsync(Stream stream'
                in data and 'DnsServer.cs:line 2336' in data,
            'multi-EDE original server overflow stack differs')
    return dict(EXPECTED_SERVER_EXCEPTION), sha(paths[0])


def validate_report(report, inputs):
    require(inputs == EXPECTED_INPUT and report['input_sha256'] == sha(INPUT)
            and report['status'] == 'captured original timeout and overflow'
            and report['controls_rejected'] == list(CONTROLS),
            'multi-EDE frozen input or controls differ')
    build_provenance(report['build'])
    header = dict(report['provenance'])
    header['process'] = report['process_ids'][0]
    header['netns'] = report['network_namespaces'][0]
    header_matches(header, inputs)
    require(len(report['process_ids']) == len(set(report['process_ids'])) == 2
            and len(report['network_namespaces']) == 2
            and all(namespace.startswith('net:[')
                    and namespace != header['parent_netns']
                    for namespace in report['network_namespaces']),
            'multi-EDE independent process or namespace isolation differs')
    require(report['comparison']['peer'] == expected_peers(inputs)
            and report['comparison']['late_peer_connection'] is False
            and report['comparison']['late_peer_data'] == ['none', 'none'],
            'multi-EDE peer observation differs')
    require(report['comparison']['client'] == EXPECTED_CLIENT,
            'multi-EDE pinned client timeout differs')
    require(report['server_exception'] == EXPECTED_SERVER_EXCEPTION
            and len(report['server_log_sha256']) == 2
            and all(len(value) == 64 and bytes.fromhex(value)
                    for value in report['server_log_sha256']),
            'multi-EDE original server exception differs')


def negative_controls(report, inputs):
    def reject(label, reason, change):
        altered = copy.deepcopy(report)
        change(altered)
        try:
            validate_report(altered, inputs)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'multi-EDE negative control accepted: {label}')

    reject(CONTROLS[0], 'peer observation differs',
           lambda bad: bad['comparison']['peer'][0]['ede'][0]
           .__setitem__('text_sha256', '0' * 64))
    reject(CONTROLS[1], 'peer observation differs',
           lambda bad: bad['comparison']['peer'].pop())
    reject(CONTROLS[2], 'client timeout differs',
           lambda bad: bad['comparison']['client'].__setitem__('kind', 'eof'))
    reject(CONTROLS[3], 'server exception differs',
           lambda bad: bad['server_exception'].__setitem__('category', 'System.IOException'))
    reject(CONTROLS[4], 'loaded assembly identity or digest differs',
           lambda bad: bad['provenance']['assemblies'][0].__setitem__('sha256', '0' * 64))
    reject(CONTROLS[5], 'source changed',
           lambda bad: bad['build']['source_sha256'].__setitem__(SOURCES[0], '0' * 64))
    reject(CONTROLS[6], 'independent process or namespace isolation differs',
           lambda bad: bad['process_ids'].__setitem__(1, bad['process_ids'][0]))
    reject(CONTROLS[7], 'independent process or namespace isolation differs',
           lambda bad: bad['network_namespaces'].__setitem__(1,
               bad['provenance']['parent_netns']))


def run(record):
    inputs = input_spec()
    build = json.loads((record / 'provenance.json').read_bytes())
    build_provenance(build, record=record)
    captures = [read_capture(record / f'reference-{suffix}.jsonl') for suffix in 'ab']
    require(all(len(rows) == 1 for _, rows in captures),
            'multi-EDE capture row count differs')
    headers = [header for header, _ in captures]
    for header in headers:
        header_matches(header, inputs)
        require(header['parent_netns'] == os.readlink('/proc/self/ns/net'),
                'multi-EDE capture parent namespace differs')
    require(len({header['process'] for header in headers}) == 2,
            'multi-EDE independent process reused')
    independent_headers = [
        {key: value for key, value in header.items() if key not in ('process', 'netns')}
        for header in headers
    ]
    require(independent_headers[0] == independent_headers[1],
            'multi-EDE process provenance differs')
    projections = [project(rows[0], inputs) for _, rows in captures]
    require(projections[0] == projections[1],
            'multi-EDE independent normalized observations differ')
    exceptions = [server_log(record, suffix) for suffix in 'ab']
    require(exceptions[0][0] == exceptions[1][0],
            'multi-EDE independent original server exception differs')
    report = {'build': build, 'input_sha256': sha(INPUT),
              'provenance': {key: value for key, value in headers[0].items()
                             if key not in ('process', 'netns')},
              'process_ids': [header['process'] for header in headers],
              'network_namespaces': [header['netns'] for header in headers],
              'comparison': projections[0],
              'server_exception': exceptions[0][0],
              'server_log_sha256': [item[1] for item in exceptions],
              'controls_rejected': list(CONTROLS),
              'status': 'captured original timeout and overflow'}
    validate_report(report, inputs)
    negative_controls(report, inputs)
    (record / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    print(record / 'comparison.json')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, nargs='?')
    parser.add_argument('inputs', type=Path, nargs='?')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.report is not None:
        require(args.run is None and args.inputs is None,
                'multi-EDE offline validation does not start capture')
        inputs = input_spec()
        report = json.loads(args.report.read_bytes())
        validate_report(report, inputs)
        negative_controls(report, inputs)
        print('Pinned original oversized multi-EDE evidence verified offline.')
        raise SystemExit(0)
    require(args.run is not None and args.inputs is not None,
            'multi-EDE capture requires run and input paths')
    require(args.inputs == INPUT or args.inputs.resolve() == INPUT,
            'multi-EDE capture input path differs')
    run(args.run)
