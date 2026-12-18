#!/usr/bin/env python3
"""Compare two isolated pinned-original oversized EDE forwarding observations."""

import argparse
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
    require(len({header['process'] for header in headers}) == 2
            and len({header['netns'] for header in headers}) == 2,
            'multi-EDE independent process or namespace reused')
    independent_headers = [
        {key: value for key, value in header.items() if key not in ('process', 'netns')}
        for header in headers
    ]
    require(independent_headers[0] == independent_headers[1],
            'multi-EDE process provenance differs')
    projections = [project(rows[0], inputs) for _, rows in captures]
    require(projections[0] == projections[1],
            'multi-EDE independent normalized observations differ')
    report = {'build': build, 'input_sha256': sha(INPUT),
              'provenance': {key: value for key, value in headers[0].items()
                             if key not in ('process', 'netns')},
              'process_ids': [header['process'] for header in headers],
              'network_namespaces': [header['netns'] for header in headers],
              'comparison': projections[0], 'status': 'provisional observation'}
    (record / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    print(record / 'comparison.json')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    require(args.inputs == INPUT or args.inputs.resolve() == INPUT,
            'multi-EDE capture input path differs')
    run(args.run)
