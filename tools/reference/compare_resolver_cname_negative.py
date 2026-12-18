#!/usr/bin/env python3
"""Compare pinned-original CNAME to terminal NXDOMAIN/NODATA observations."""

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
from policy_report_wire import read_name, record_sections


ROOT = Path(__file__).resolve().parents[2]
SOURCES = (
    'tools/reference/ResolverCnameNegative/ResolverCnameNegative.csproj',
    'tools/reference/ResolverCnameNegative/Program.cs',
    'tools/reference/capture_resolver_cname_negative.sh',
    'tools/reference/compare_resolver_cname_negative.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-cname-negative-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
CONTROLS = (
    'client negative code', 'client alias target', 'client ECS scope',
    'upstream alias ECS scope', 'upstream terminal code',
    'cache alias scope', 'cache terminal negative code', 'warm peer work',
    'loaded assembly digest', 'reused process', 'source digest',
    'peer observer control',
)
MODES = ('nxdomain', 'nodata')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_inputs(inputs):
    require(inputs == {
        'case': 'S05-ECS-001',
        'scenario': 'cname_terminal_negative',
        'name': 'alias.lab.example',
        'target': 'missing.lab.example',
        'zone': 'lab.example',
        'client_ecs': {'address': '198.51.100.77', 'source': 24},
        'client_sources': ['127.0.0.31', '127.0.0.32'],
        'modes': list(MODES),
        'alias_scope': 16,
        'denial_scope': 24,
        'ttl': 60,
        'soa_minimum': 45,
        'udp_limit': 1232,
        'first_id': 22100,
        'quiet_ms': 100,
        'bouncy_castle_sha256':
            'ef92fc661e8d7ba8ec4d39a7cdfcdba41f14cb327f0d24fe79d0b5bb428899b5',
    }, 'CNAME-negative input identity changed')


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
            'CNAME-negative pinned assembly inventories disagree')
    hashes['BouncyCastle.Cryptography, Version=2.0.0.0, Culture=neutral, PublicKeyToken=072edcf4a5328938'] = inputs['bouncy_castle_sha256']
    return hashes


def check_header(header, mode, inputs):
    require(type(header.get('process')) is int and header['process'] > 0
            and header.get('runtime') == '10.0.16'
            and header.get('culture') == 'en-US'
            and header.get('path') == 'DnsServer UDP/Forwarder/CacheZoneManager'
            and header.get('case_id') == inputs['case']
            and header.get('scenario') == inputs['scenario']
            and header.get('mode') == mode
            and header.get('peer_observer_control') is True
            and header.get('ecs_enabled') is True
            and header.get('max_source') == inputs['client_ecs']['source']
            and header.get('forwarder_peer') == '127.0.0.11:53011'
            and header.get('observation_ms') == inputs['quiet_ms'],
            'CNAME-negative capture identity or observer changed')
    assemblies = header.get('assemblies')
    require(type(assemblies) is list and len(assemblies) == 4
            and {row['identity']: row['sha256'] for row in assemblies}
            == expected_assemblies(inputs),
            'CNAME-negative loaded assembly digest changed')


def dns_packet(raw, inputs, *, qname, ident, response, rcode=0,
               alias=False, denial=False, scope=0, label='packet'):
    wire = bytes.fromhex(raw)
    require(len(wire) >= 12, f'{label} DNS header truncated')
    packet_id, flags, questions, answers, authorities, additionals = struct.unpack_from('!6H', wire)
    expected = (0x8180 | rcode) if response else 0x0100
    require((ident is None or packet_id == ident)
            and (flags, questions, answers, authorities, additionals)
            == (expected, 1, int(alias), int(denial), 1)
            and wire[12:12 + len(question_wire(qname))] == question_wire(qname),
            f'{label} DNS header or question changed')
    answer, authority, additional = record_sections(wire)
    require(len(answer) == int(alias) and len(authority) == int(denial)
            and len(additional) == 1, f'{label} DNS sections changed')
    if alias:
        record, = answer
        target, end = read_name(wire, record.offset)
        require(record.owner == inputs['name'] and record.kind == 5
                and record.dns_class == 1 and record.ttl == inputs['ttl']
                and target == inputs['target'] and end == record.offset + len(record.data),
                f'{label} CNAME target changed')
    if denial:
        record, = authority
        primary, next_offset = read_name(wire, record.offset)
        responsible, next_offset = read_name(wire, next_offset)
        require(next_offset + 20 == record.offset + len(record.data),
                f'{label} SOA layout changed')
        numbers = struct.unpack_from('!5I', wire, next_offset)
        require(record.owner == inputs['zone'] and record.kind == 6
                and record.dns_class == 1 and record.ttl == inputs['ttl']
                and primary == 'ns.' + inputs['zone']
                and responsible == 'hostmaster.' + inputs['zone']
                and numbers == (1, 60, 60, 600, inputs['soa_minimum']),
                f'{label} SOA proof changed')
    option, = additional
    expected_ecs = ecs_option(ipaddress.ip_address(inputs['client_ecs']['address']),
                              inputs['client_ecs']['source'], scope)
    require(option.owner == '' and option.kind == 41
            and option.dns_class == inputs['udp_limit'] and option.ttl == 0
            and option.data == expected_ecs,
            f'{label} ECS option or scope changed')
    return packet_id


def check_cache(records, mode, inputs):
    require(type(records) is list and len(records) == 2,
            'CNAME-negative cache record count changed')
    alias, terminal = records
    tag = 'DnsServerCore.Dns.ResourceRecords.CacheRecordInfo'
    require(alias == {
        'owner': inputs['name'], 'type': 5, 'ttl': inputs['ttl'],
        'data': inputs['target'] + '.', 'tag_type': tag,
        'ecs_property_present': True, 'ecs': '198.51.0.0/16',
    }, 'CNAME-negative cache alias scope or target changed')
    expected_code = 'NxDomain' if mode == 'nxdomain' else 'NoError'
    prefix = f'NegativeCache: {expected_code}; {inputs["zone"]}.'
    require(terminal.get('owner') == inputs['target'] and terminal.get('type') == 1
            and terminal.get('ttl') == inputs['soa_minimum']
            and terminal.get('tag_type') == tag
            and terminal.get('ecs_property_present') is True
            and terminal.get('ecs') == '198.51.100.0/24',
            'CNAME-negative cache terminal metadata changed')
    data = terminal.get('data')
    require(type(data) is str and data.startswith(prefix)
            and data.split()[-7:] == ['ns.lab.example.', 'hostmaster.lab.example.', '1',
                                      '60', '60', '600', str(inputs['soa_minimum'])],
            'CNAME-negative cache terminal negative code or SOA changed')


def check_trial(header, row, mode, inputs):
    check_header(header, mode, inputs)
    require(row.get('case') == inputs['case'] and row.get('mode') == mode
            and row.get('late_peer_request') is False
            and type(row.get('clients')) is list and len(row['clients']) == 2
            and type(row.get('peers')) is list and len(row['peers']) == 2,
            'CNAME-negative trial shape or late peer work changed')
    require([entry.get('peer_requests') for entry in row['clients']] == [2, 0],
            'CNAME-negative cold or warm peer work changed')
    code = 3 if mode == 'nxdomain' else 0
    client_cname_ttls = []
    client_soa_ttls = []
    for index, entry in enumerate(row['clients']):
        phase = 'cold' if index == 0 else 'warm'
        source, port = entry['source'].rsplit(':', 1)
        require(entry['phase'] == phase
                and source == inputs['client_sources'][index]
                and port.isdecimal() and 0 < int(port) <= 65535,
                'CNAME-negative client source changed')
        ident = inputs['first_id'] + MODES.index(mode) * 10 + index
        dns_packet(entry['query_hex'], inputs, qname=inputs['name'], ident=ident,
                   response=False, label='client query')
        dns_packet(entry['response_hex'], inputs, qname=inputs['name'], ident=ident,
                   response=True, rcode=code, alias=True, denial=True,
                   scope=inputs['denial_scope'], label='client response')
        answers, authorities, _ = record_sections(bytes.fromhex(entry['response_hex']))
        client_cname_ttls.append(answers[0].ttl)
        client_soa_ttls.append(authorities[0].ttl)
    for index, entry in enumerate(row['peers']):
        kind = 'alias' if index == 0 else 'terminal'
        require(entry['phase'] == 'cold' and entry['kind'] == kind,
                'CNAME-negative peer order changed')
        source, port = entry['source'].rsplit(':', 1)
        require(source == '127.0.0.1' and port.isdecimal() and 0 < int(port) <= 65535,
                'CNAME-negative peer source changed')
        qname = inputs['name'] if kind == 'alias' else inputs['target']
        peer_id = dns_packet(entry['query_hex'], inputs, qname=qname, ident=None,
                             response=False, label=f'{kind} peer query')
        dns_packet(entry['response_hex'], inputs, qname=qname, ident=peer_id,
                   response=True, rcode=code if kind == 'terminal' else 0,
                   alias=kind == 'alias', denial=kind == 'terminal',
                   scope=inputs['alias_scope'] if kind == 'alias' else inputs['denial_scope'],
                   label=f'{kind} peer response')
    check_cache(row['cache_records'], mode, inputs)
    return {
        'mode': mode, 'client_rcode': code, 'client_cname': inputs['target'],
        'client_soa': inputs['zone'], 'client_cname_ttls': client_cname_ttls,
        'client_soa_ttls': client_soa_ttls,
        'client_ecs_source': inputs['client_ecs']['source'],
        'client_ecs_scope': inputs['denial_scope'],
        'peer_queries': [[inputs['name'], 'A'], [inputs['target'], 'A']],
        'peer_scopes': [inputs['alias_scope'], inputs['denial_scope']],
        'peer_requests': [2, 0], 'late_peer_request': False,
        'cache_alias_scope': '198.51.0.0/16',
        'cache_terminal_scope': '198.51.100.0/24',
        'cache_terminal_code': 'NxDomain' if mode == 'nxdomain' else 'NoError',
        'cache_terminal_ttl': inputs['soa_minimum'],
    }


def compare(first, second, inputs):
    require(len(first) == len(second) == 2,
            'CNAME-negative scenario membership changed')
    results = []
    processes = []
    for (a, b, mode) in zip(first, second, MODES, strict=True):
        left = check_trial(a[0], a[1], mode, inputs)
        right = check_trial(b[0], b[1], mode, inputs)
        require(left == right, f'CNAME-negative {mode} independent outcome changed')
        results.append(left)
        processes.extend((a[0]['process'], b[0]['process']))
    require(len(set(processes)) == 4,
            'CNAME-negative process identity reused')
    return results, processes


def check_build(build, *, raw=None, directory=None, committed=False):
    commit = build.get('source_commit')
    require(set(build.get('source_sha256', {})) == set(SOURCES)
            and type(commit) is str and re.fullmatch(r'[0-9a-f]{40}', commit)
            and subprocess.run(['git', 'cat-file', '-e', commit + '^{commit}'],
                               cwd=ROOT, capture_output=True, check=False).returncode == 0
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, capture_output=True, check=False).returncode == 0
            and build.get('dotnet_sdk') == '10.0.405'
            and build.get('technitium_library_commit')
            == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and build.get('dns_server_commit')
            == '9c16176002f17d88a255180d2668169411dc39e7'
            and type(build.get('runner_dll_sha256')) is str
            and re.fullmatch(r'[0-9a-f]{64}', build['runner_dll_sha256']),
            'CNAME-negative build provenance changed')
    if raw is not None:
        require(build.get('input_sha256') == hashlib.sha256(raw).hexdigest(),
                'CNAME-negative input digest changed')
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(build.get('source_committed') is (not bool(dirty)),
            'CNAME-negative committed status changed')
    if committed:
        require(build['source_committed'] is True and not dirty,
                'CNAME-negative source remains provisional')
    for path, digest in build['source_sha256'].items():
        require(sha(ROOT / path) == digest,
                f'CNAME-negative source digest changed: {path}')
        if build['source_committed']:
            recorded = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                                      capture_output=True, check=False)
            require(recorded.returncode == 0
                    and hashlib.sha256(recorded.stdout).hexdigest() == digest,
                    f'CNAME-negative source not committed at capture: {path}')
    if directory is not None:
        require(sha(directory / 'bin/ResolverCnameNegative.dll') == build['runner_dll_sha256'],
                'CNAME-negative runner DLL digest changed')


def reject_controls(first, second, inputs, build):
    rejected = []

    def mutate(label, reason, change):
        a, b = copy.deepcopy(first), copy.deepcopy(second)
        change(a, b)
        try:
            compare(a, b, inputs)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
            rejected.append(label)
            return
        raise ValueError(f'CNAME-negative negative control accepted: {label}')

    def alter_wire(raw, old, new):
        wire = bytes.fromhex(raw)
        require(wire.count(old) == 1, 'CNAME-negative control could not locate bytes')
        return wire.replace(old, new).hex()

    def alter_rcode(raw, code):
        wire = bytearray.fromhex(raw)
        wire[3] = (wire[3] & 0xF0) | code
        return wire.hex()

    mutate(CONTROLS[0], 'client response DNS header', lambda a, b: b[0][1]['clients'][0].__setitem__(
        'response_hex', alter_rcode(b[0][1]['clients'][0]['response_hex'], 0)))
    mutate(CONTROLS[1], 'client response CNAME target', lambda a, b: b[0][1]['clients'][0].__setitem__(
        'response_hex', alter_wire(b[0][1]['clients'][0]['response_hex'], b'\x07missing', b'\x07zissing')))
    client_ecs = ecs_option(ipaddress.ip_address(inputs['client_ecs']['address']), 24, 24)
    wrong_ecs = ecs_option(ipaddress.ip_address(inputs['client_ecs']['address']), 24, 16)
    mutate(CONTROLS[2], 'client response ECS option', lambda a, b: b[0][1]['clients'][0].__setitem__(
        'response_hex', alter_wire(b[0][1]['clients'][0]['response_hex'], client_ecs, wrong_ecs)))
    upstream_alias = ecs_option(ipaddress.ip_address(inputs['client_ecs']['address']), 24, 16)
    upstream_wrong = ecs_option(ipaddress.ip_address(inputs['client_ecs']['address']), 24, 24)
    mutate(CONTROLS[3], 'alias peer response ECS option', lambda a, b: b[0][1]['peers'][0].__setitem__(
        'response_hex', alter_wire(b[0][1]['peers'][0]['response_hex'], upstream_alias, upstream_wrong)))
    mutate(CONTROLS[4], 'terminal peer response DNS header', lambda a, b: b[0][1]['peers'][1].__setitem__(
        'response_hex', alter_rcode(b[0][1]['peers'][1]['response_hex'], 0)))
    mutate(CONTROLS[5], 'cache alias scope', lambda a, b: b[0][1]['cache_records'][0].__setitem__(
        'ecs', '198.51.100.0/24'))
    mutate(CONTROLS[6], 'cache terminal negative code', lambda a, b: b[0][1]['cache_records'][1].__setitem__(
        'data', b[0][1]['cache_records'][1]['data'].replace('NxDomain', 'NoError')))
    mutate(CONTROLS[7], 'cold or warm peer work', lambda a, b: b[0][1]['clients'][1].__setitem__(
        'peer_requests', 1))
    mutate(CONTROLS[8], 'loaded assembly digest', lambda a, b: b[0][0]['assemblies'][0].__setitem__(
        'sha256', '0' * 64))
    mutate(CONTROLS[9], 'process identity reused', lambda a, b: b[0][0].__setitem__(
        'process', a[0][0]['process']))
    mutate(CONTROLS[11], 'capture identity or observer', lambda a, b: b[0][0].__setitem__(
        'peer_observer_control', False))
    bad = copy.deepcopy(build)
    bad['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        check_build(bad)
    except ValueError as error:
        require('source digest changed' in str(error),
                f'{CONTROLS[10]} rejected for wrong reason: {error}')
        rejected.insert(10, CONTROLS[10])
    else:
        raise ValueError(f'CNAME-negative negative control accepted: {CONTROLS[10]}')
    require(rejected == list(CONTROLS), 'CNAME-negative control order differs')
    return rejected


def read_trial(path):
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    require(len(rows) == 2, f'CNAME-negative trial missing header or result: {path}')
    return rows


def validate_report(report, inputs_path):
    raw = inputs_path.read_bytes()
    inputs = json.loads(raw)
    check_inputs(inputs)
    check_build(report['fixture_build'], raw=raw, committed=True)
    require(report.get('case') == inputs['case']
            and report.get('input_sha256') == hashlib.sha256(raw).hexdigest()
            and report.get('controls_rejected') == list(CONTROLS)
            and report.get('loaded_assemblies') is not None
            and {row['identity']: row['sha256'] for row in report['loaded_assemblies']}
            == expected_assemblies(inputs)
            and type(report.get('process_ids')) is list
            and len(report['process_ids']) == len(set(report['process_ids'])) == 4,
            'CNAME-negative normalized report identity or provenance changed')
    expected = [{
        'mode': mode, 'client_rcode': 3 if mode == 'nxdomain' else 0,
        'client_cname': inputs['target'], 'client_soa': inputs['zone'],
        'client_cname_ttls': [60, 60], 'client_soa_ttls': [60, 60],
        'client_ecs_source': 24, 'client_ecs_scope': 24,
        'peer_queries': [[inputs['name'], 'A'], [inputs['target'], 'A']],
        'peer_scopes': [16, 24], 'peer_requests': [2, 0],
        'late_peer_request': False, 'cache_alias_scope': '198.51.0.0/16',
        'cache_terminal_scope': '198.51.100.0/24',
        'cache_terminal_code': 'NxDomain' if mode == 'nxdomain' else 'NoError',
        'cache_terminal_ttl': 45,
    } for mode in MODES]
    require(report.get('results') == expected,
            'CNAME-negative normalized result changed')


def main(directory, inputs_path):
    raw = inputs_path.read_bytes()
    inputs = json.loads(raw)
    check_inputs(inputs)
    first = [read_trial(directory / f'a-{index}' / 'reference.jsonl') for index in range(2)]
    second = [read_trial(directory / f'b-{index}' / 'reference.jsonl') for index in range(2)]
    results, process_ids = compare(first, second, inputs)
    build = json.loads((directory / 'provenance.json').read_text())
    check_build(build, raw=raw, directory=directory)
    controls = reject_controls(first, second, inputs, build)
    report = {
        'case': inputs['case'], 'input_sha256': build['input_sha256'],
        'fixture_build': build, 'process_ids': process_ids,
        'loaded_assemblies': first[0][0]['assemblies'],
        'results': results, 'controls_rejected': controls,
    }
    (directory / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    if build['source_committed']:
        validate_report(report, inputs_path)
    print('Original CNAME terminal NXDOMAIN/NODATA agreed across four independent processes; '
          'twelve cause-specific controls rejected.')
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
        path = args.report.parent / 'resolver-cname-negative-inputs.json'
        validate_report(json.loads(args.report.read_text()), path)
        print('Committed original CNAME-negative evidence verified offline.')
    else:
        require(args.run is not None and args.inputs is not None,
                'raw run and input path are required')
        main(args.run, args.inputs)
