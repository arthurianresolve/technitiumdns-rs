#!/usr/bin/env python3
"""Validate two pinned original Q027 ECS TTL-zero denial schedules."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import subprocess

from compare_policy_lists import read_capture, require
from compare_resolver_ecs_wire import ecs_option, question_wire
from policy_report_wire import read_name, record_sections


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-ecs-zero-denial-inputs.json'
OVERLAYS = ('tools/reference/ResolverReply/Program.cs',
            'tools/reference/ResolverReply/ResolverEcsZeroDenial.cs')
INPUTS = ('evidence/s05/resolver-ecs-zero-denial-inputs.json',
          'evidence/s00/review-2026-12-15/reproduction.json',
          'evidence/s04/core-wire-reference.json')
HELPERS = ('tools/reference/capture_resolver_ecs_zero_denial.sh',
           'tools/reference/compare_resolver_ecs_zero_denial.py',
           'tools/reference/compare_policy_lists.py',
           'tools/reference/compare_resolver_ecs_wire.py',
           'tools/reference/policy_report_wire.py')
CONTROLS = ('denial RCODE changed', 'client AD flag changed',
            'SOA TTL changed', 'SOA minimum changed',
            'SOA owner changed',
            'peer ECS scope changed', 'retained cache tag changed',
            'peer count changed', 'observer disabled', 'assembly digest changed',
            'source digest changed', 'process identity reused')
IDS = ('prime-broad', 'prime-disjoint', 'deny-covered',
       'read-covered', 'read-disjoint')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def source_check(source, folder):
    commit = source.get('source_commit')
    require(type(commit) is str and len(commit) == 40 and
            source.get('overlays') == list(OVERLAYS) and
            source.get('dotnet_sdk') == '10.0.405' and
            source.get('technitium_library_commit') ==
            'e977ca5c56e0eda080b17fcd6eb4291c108be7db' and
            source.get('dns_server_commit') ==
            '9c16176002f17d88a255180d2668169411dc39e7',
            'zero-denial source identity differs')
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=ROOT, capture_output=True, check=False).returncode == 0,
            'zero-denial source commit is not an ancestor')
    archive = source.get('runner_source_sha256')
    actual = {str(path.relative_to(folder / 'source'))
              for path in (folder / 'source/tools/reference/ResolverReply').iterdir()
              if path.is_file()}
    tracked = subprocess.run(
        ['git', 'ls-tree', '-r', '--name-only', commit,
         'tools/reference/ResolverReply'], cwd=ROOT, capture_output=True,
        check=True, text=True).stdout.splitlines()
    require(type(archive) is dict and set(archive) == actual and
            actual == set(tracked) | set(OVERLAYS) and
            'tools/reference/ResolverReply/ResolverReply.csproj' in actual,
            'zero-denial runner archive membership differs')
    for path, digest in archive.items():
        require(type(digest) is str and len(digest) == 64 and
                sha(folder / 'source' / path) == digest,
                f'zero-denial runner source digest differs: {path}')
        if path in OVERLAYS:
            require(sha(ROOT / path) == digest,
                    f'zero-denial overlay source digest differs: {path}')
        else:
            blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                                  capture_output=True, check=False)
            require(blob.returncode == 0 and
                    hashlib.sha256(blob.stdout).hexdigest() == digest,
                    f'zero-denial Git archive digest differs: {path}')
    for key, names in (('inputs_sha256', INPUTS), ('helpers_sha256', HELPERS)):
        require(type(source.get(key)) is dict and set(source[key]) == set(names),
                f'zero-denial {key} membership differs')
        for path in names:
            require(source[key][path] == sha(ROOT / path),
                    f'zero-denial source digest differs: {path}')
    require(source.get('runner_dll_sha256') == sha(folder / 'bin/ResolverReply.dll'),
            'zero-denial executed DLL digest differs')
    s00 = json.loads((ROOT / INPUTS[1]).read_bytes())['build_sha256']
    s04 = json.loads((ROOT / INPUTS[2]).read_bytes())['provenance']['assemblies']
    common = next(row for row in s04 if row['identity'].startswith(
        'DnsServerCore.ApplicationCommon, '))
    for name, digest in (('DnsServerCore', s00['DnsServerCore']),
                         ('TechnitiumLibrary.Net', s00['TechnitiumLibrary.Net']),
                         ('DnsServerCore.ApplicationCommon', common['sha256'])):
        require(sha(folder / 'bin' / f'{name}.dll') == digest,
                f'zero-denial copied assembly digest differs: {name}')


def header_check(header, spec):
    require(type(header.get('process')) is int and header['process'] > 0 and
            header.get('runtime') == '10.0.16' and
            header.get('culture') == 'en-US' and
            header.get('path') == 'DnsServer UDP/Forwarder' and
            header.get('case_id') == spec['case'] == 'S05-STALE-ZERO-DENIAL' and
            header.get('peer_observer_control') is True and
            header.get('forwarder_peer') == '127.0.0.11:53011' and
            header.get('max_source') == spec['max_source'] == 24 and
            header.get('observation_ms') == spec['observation_ms'] == 100,
            'zero-denial reference process or observer identity differs')
    s00 = json.loads((ROOT / INPUTS[1]).read_bytes())['build_sha256']
    s04 = json.loads((ROOT / INPUTS[2]).read_bytes())['provenance']['assemblies']
    common = next(row for row in s04 if row['identity'].startswith(
        'DnsServerCore.ApplicationCommon, '))
    expected = {row['identity']: row['sha256'] for row in s04 if
                row['identity'].split(', ', 1)[0] in
                ('DnsServerCore', 'TechnitiumLibrary.Net',
                 'DnsServerCore.ApplicationCommon')}
    require(len(expected) == 3 and expected[next(name for name in expected if
            name.startswith('DnsServerCore, '))] == s00['DnsServerCore'] and
            expected[next(name for name in expected if
            name.startswith('TechnitiumLibrary.Net, '))] == s00['TechnitiumLibrary.Net'] and
            expected[common['identity']] == common['sha256'],
            'zero-denial pinned assembly inventory differs')
    found = header.get('assemblies')
    require(type(found) is list and len(found) == 3 and
            {row['identity']: row['sha256'] for row in found} == expected,
            'zero-denial loaded assembly digest differs')


def options(record):
    require(record.owner == '' and record.kind == 41 and
            record.dns_class == 1232 and record.ttl == 0,
            'zero-denial OPT header differs')
    result = []
    offset = 0
    while offset < len(record.data):
        require(offset + 4 <= len(record.data), 'zero-denial EDNS option truncated')
        code, length = struct.unpack_from('!HH', record.data, offset)
        value = record.data[offset + 4:offset + 4 + length]
        require(len(value) == length, 'zero-denial EDNS option value truncated')
        result.append((code, value))
        offset += 4 + length
    return result


def soa(wire, record, zone):
    require(record.owner == zone and record.kind == 6 and record.dns_class == 1,
            'zero-denial SOA owner or type differs')
    start = record.offset
    primary, first_end = read_name(wire, start)
    responsible, second_end = read_name(wire, first_end)
    require(second_end + 20 == start + len(record.data),
            'zero-denial SOA RDATA length differs')
    serial, refresh, retry, expire, minimum = struct.unpack_from('!5I', wire, second_end)
    return {'owner': record.owner, 'ttl': record.ttl, 'minimum': minimum,
            'primary': primary, 'responsible': responsible,
            'serial': serial, 'refresh': refresh, 'retry': retry, 'expire': expire}


def dns_packet(wire_hex, spec, scenario, *, query=False, ident=None):
    wire = bytes.fromhex(wire_hex)
    require(len(wire) >= 12 and wire[12:12 + len(question_wire(scenario['name']))] ==
            question_wire(scenario['name']), 'zero-denial DNS question differs')
    packet_id, flags, qd, an, ns, ar = struct.unpack_from('!6H', wire)
    require(ident is None or packet_id == ident, 'zero-denial transaction ID differs')
    require(qd == 1 and (flags == 0x0100 if query else
            flags in (0x8180, 0x8182, 0x8183)),
            'zero-denial DNS response flags differ')
    answers, authority, additional = record_sections(wire)
    require(len(answers) == an and len(authority) == ns and
            len(additional) == ar and len(additional) == 1,
            'zero-denial DNS section count differs')
    require(len(answers) <= 1 and len(authority) <= 1,
            'zero-denial answer or authority count differs')
    address = None
    if answers:
        answer = answers[0]
        require(answer.owner == scenario['name'] and answer.kind == 1 and
                answer.dns_class == 1 and len(answer.data) == 4,
                'zero-denial A record differs')
        address = str(ipaddress.IPv4Address(answer.data))
    authority_soa = soa(wire, authority[0], scenario['zone']) if authority else None
    opts = options(additional[0])
    require(len([code for code, _ in opts if code == 8]) == 1 and
            all(code in (8, 15) for code, _ in opts),
            'zero-denial ECS or EDE set differs')
    ecs = next(value for code, value in opts if code == 8)
    require(len(ecs) >= 4 and len(ecs) <= 8 and ecs[:2] == b'\0\1',
            'zero-denial ECS value differs')
    source, scope = ecs[2], ecs[3]
    require(source <= 32 and scope <= 32 and
            len(ecs) == 4 + (source + 7) // 8,
            'zero-denial ECS prefix bounds differ')
    ede = []
    for code, value in opts:
        if code != 15:
            continue
        require(len(value) >= 2, 'zero-denial EDE truncated')
        ede.append({'code': int.from_bytes(value[:2], 'big'),
                    'text': value[2:].decode('utf-8')})
    return {'id': packet_id, 'flags': flags, 'rcode': flags & 0xf, 'answer': address,
            'answer_ttl': answers[0].ttl if answers else None,
            'soa': authority_soa, 'ecs_source': source, 'ecs_scope': scope,
            'ede': ede}


def stored(rows):
    require(type(rows) is list and len(rows) <= 4,
            'zero-denial retained cache state unbounded')
    result = []
    for row in rows:
        require(type(row) is dict and row.get('type') == 'A' and
                row.get('special') in (None, 'NegativeCache', 'FailureCache') and
                row.get('special_rcode') in (None, 'NoError', 'NxDomain', 'ServerFailure') and
                row.get('scope') in ('198.51.0.0/16', '198.51.100.0/24',
                                     '203.0.113.0/24') and
                row.get('address') in (None, '192.0.2.16', '192.0.2.113',
                                      '192.0.2.99', '192.0.2.114') and
                type(row.get('ttl')) is int and 0 <= row['ttl'] <= 60 and
                type(row.get('original_ttl')) is int and 0 <= row['original_ttl'] <= 60 and
                type(row.get('expired')) is bool and type(row.get('stale')) is bool and
                (row.get('soa_ttl') is None or
                 type(row['soa_ttl']) is int and 0 <= row['soa_ttl'] <= 30) and
                row.get('soa_minimum') in (None, 0),
                'zero-denial retained cache tag, SOA or TTL differs')
        result.append(row)
    require(len({row['scope'] for row in result}) == len(result),
            'zero-denial retained duplicate ECS scope')
    return result


def direct(row, spec, scenario):
    if row is None:
        return None
    require(type(row) is dict and row.get('rcode') in ('NoError', 'NxDomain', 'ServerFailure') and
            type(row.get('answers')) is list and len(row['answers']) <= 1 and
            type(row.get('authority')) is list and len(row['authority']) <= 1,
            'zero-denial direct cache result differs')
    typed = dns_packet(row['response_hex'], spec, scenario, ident=0)
    require(typed['rcode'] == {'NoError': 0, 'NxDomain': 3,
                               'ServerFailure': 2}[row['rcode']] and
            row['answers'] == ([] if typed['answer'] is None else
                               [{'type': 'A', 'ttl': typed['answer_ttl'],
                                 'address': typed['answer']}]) and
            row['authority'] == ([] if typed['soa'] is None else
                                 [{'type': 'SOA', 'ttl': typed['soa']['ttl'],
                                   'soa_minimum': typed['soa']['minimum']}]),
            'zero-denial direct cache typed result differs from wire')
    return typed


def trial_check(trial, spec):
    require(trial.get('case') == spec['case'] and
            len(trial.get('rows', [])) == len(IDS) and
            trial.get('scenario') in ('nxdomain', 'nodata') and
            trial.get('initial_entries') == 0 and
            trial.get('initial_stored') == [],
            'zero-denial scenario membership differs')
    scenario = next(row for row in spec['scenarios'] if row['kind'] == trial['scenario'])
    require(trial['name'] == scenario['name'] and
            [row['id'] for row in trial['rows']] == list(IDS) and
            [row['id'] for row in scenario['steps']] == list(IDS),
            'zero-denial scenario schedule differs')
    result = []
    for index, (row, step) in enumerate(zip(trial['rows'], scenario['steps'], strict=True)):
        client = ipaddress.IPv4Address(step['address'])
        option = ecs_option(client, step['source'], 0)
        expected = (struct.pack('!6H', spec['first_id'] +
                    (0 if trial['scenario'] == 'nxdomain' else len(IDS)) + index,
                    0x0100, 1, 0, 0, 1) + question_wire(scenario['name']) +
                    struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, len(option)) + option)
        require(bytes.fromhex(row['query_hex']) == expected,
                'zero-denial exact client query differs')
        reply = dns_packet(row['response_hex'], spec, scenario,
                           ident=int.from_bytes(expected[:2], 'big'))
        require(reply['answer'] in (None, *(item['peer_answer'] for item in scenario['steps'])),
                'zero-denial client A outside controlled peer answers')
        count = row.get('peer_requests')
        require(type(count) is int and count in (0, 1) and
                (row.get('peer') is None) == (count == 0) and
                type(row.get('peer_after_client')) is bool,
                'zero-denial peer count differs')
        require(index >= 3 or count == 1,
                'zero-denial priming or denial missed controlled peer')
        peer = None
        if count:
            peer = row['peer']
            query = bytes.fromhex(peer['query_hex'])
            source, port = peer['requester'].rsplit(':', 1)
            require(source == '127.0.0.1' and port.isdecimal() and
                    1 <= int(port) <= 65535,
                    'zero-denial peer source differs')
            pquery = dns_packet(peer['query_hex'], spec, scenario, query=True)
            presponse = dns_packet(peer['response_hex'], spec, scenario, ident=pquery['id'])
            peer_query_options = options(record_sections(bytes.fromhex(peer['query_hex']))[2][0])
            peer_response_options = options(record_sections(bytes.fromhex(peer['response_hex']))[2][0])
            require(peer_query_options == [(8, ecs_option(client, spec['max_source'], 0)[4:])] and
                    peer_response_options == [(8, ecs_option(client, spec['max_source'],
                                                            step['peer_scope'])[4:])],
                    'zero-denial peer ECS address or option differs')
            require(pquery['rcode'] == 0 and pquery['answer'] is None and
                    pquery['soa'] is None and pquery['ecs_source'] == spec['max_source'] and
                    pquery['ecs_scope'] == 0 and
                    presponse['rcode'] == (3 if step['peer_kind'] == 'denial' and
                                           scenario['kind'] == 'nxdomain' else 0) and
                    presponse['ecs_source'] == spec['max_source'] and
                    presponse['ecs_scope'] == step['peer_scope'],
                    'zero-denial peer ECS query or response differs')
            if step['peer_kind'] == 'denial':
                require(presponse['answer'] is None and
                        presponse['soa'] == {'owner': scenario['zone'], 'ttl': 0,
                                              'minimum': 0, 'primary': 'ns.example',
                                              'responsible': 'hostmaster.example',
                                              'serial': 1, 'refresh': 60, 'retry': 60,
                                              'expire': 600},
                        'zero-denial peer SOA TTL or minimum differs')
            else:
                require(presponse['answer'] == step['peer_answer'] and
                        presponse['answer_ttl'] == step['peer_ttl'] and
                        presponse['soa'] is None,
                        'zero-denial peer A differs')
            peer = {'query_hex': ('0000' + peer['query_hex'][4:]),
                    'response_hex': ('0000' + peer['response_hex'][4:]),
                    'requester': '127.0.0.1:*', 'typed': presponse}
            peer['typed']['id'] = 0
        result.append({'id': row['id'], 'query_hex': row['query_hex'],
                       'response_hex': row['response_hex'], 'client': reply,
                       'peer_requests': count, 'peer_after_client': row['peer_after_client'],
                       'peer': peer, 'stored_after': stored(row['stored_after'])})
    before = trial['before_covered']
    require(type(before) is dict and set(before) ==
            {'stored', 'covered_fresh', 'covered_stale',
             'disjoint_fresh', 'disjoint_stale'},
            'zero-denial before-covered state missing')
    return {'scenario': trial['scenario'], 'name': trial['name'],
            'initial_entries': trial['initial_entries'],
            'initial_stored': trial['initial_stored'], 'rows': result,
            'before_covered': {name: stored(value) if name == 'stored' else
                               direct(value, spec, scenario)
                               for name, value in before.items()}}


def comparable(value):
    result = copy.deepcopy(value)
    for trial in result:
        for row in trial['rows']:
            row['client'].pop('answer_ttl')
            if row['client']['soa'] is not None:
                row['client']['soa'].pop('ttl')
            row.pop('response_hex')
            for record in row['stored_after']:
                record.pop('ttl')
            if row['peer'] is not None:
                row['peer']['typed'].pop('answer_ttl')
                if row['peer']['typed']['soa'] is not None:
                    row['peer']['typed']['soa'].pop('ttl')
        for record in trial['before_covered']['stored']:
            record.pop('ttl')
        for key in ('covered_fresh', 'covered_stale', 'disjoint_fresh', 'disjoint_stale'):
            direct_row = trial['before_covered'][key]
            if direct_row is not None:
                direct_row.pop('answer_ttl')
                if direct_row['soa'] is not None:
                    direct_row['soa'].pop('ttl')
    return result


def ttl_values(value):
    values = []
    for trial in value:
        for row in trial['rows']:
            client = row['client']
            if client['answer_ttl'] is not None:
                values.append(client['answer_ttl'])
            if client['soa'] is not None:
                values.append(client['soa']['ttl'])
            values.extend(record['ttl'] for record in row['stored_after'])
        values.extend(record['ttl'] for record in trial['before_covered']['stored'])
        for key in ('covered_fresh', 'covered_stale', 'disjoint_fresh', 'disjoint_stale'):
            direct_row = trial['before_covered'][key]
            if direct_row is not None:
                if direct_row['answer_ttl'] is not None:
                    values.append(direct_row['answer_ttl'])
                if direct_row['soa'] is not None:
                    values.append(direct_row['soa']['ttl'])
    return values


def compare(first, second, spec):
    left, first_rows = first
    right, second_rows = second
    require(type(left.get('process')) is int and type(right.get('process')) is int and
            left['process'] > 0 and right['process'] > 0 and
            left['process'] != right['process'],
            'zero-denial process identity reused')
    header_check(left, spec)
    header_check(right, spec)
    require({key: value for key, value in left.items() if key != 'process'} ==
            {key: value for key, value in right.items() if key != 'process'},
            'zero-denial process provenance differs')
    require(len(first_rows) == len(second_rows) == len(spec['scenarios']) == 2 and
            [row['scenario'] for row in first_rows] ==
            [row['scenario'] for row in second_rows] == ['nxdomain', 'nodata'],
            'zero-denial scenario count differs')
    first_typed = [trial_check(row, spec) for row in first_rows]
    second_typed = [trial_check(row, spec) for row in second_rows]
    require(comparable(first_typed) == comparable(second_typed),
            'zero-denial independent typed observations differ')
    left_ttls, right_ttls = ttl_values(first_typed), ttl_values(second_typed)
    require(len(left_ttls) == len(right_ttls) and
            all(abs(left - right) <= 2 for left, right in
                zip(left_ttls, right_ttls, strict=True)),
            'zero-denial independent TTLs exceed two-second bound')
    return {'process_ids': [left['process'], right['process']],
            'header': {key: value for key, value in left.items() if key != 'process'},
            'result': first_typed, 'repeat': second_typed,
            'comparison': 'same typed state; paired TTLs within two seconds; peer IDs normalized'}


def controls(first, second, spec, source, folder):
    edits = []
    changed = copy.deepcopy(second)
    row = changed[1][0]['rows'][2]['peer']
    wire = bytearray.fromhex(row['response_hex'])
    wire[3] = (wire[3] & 0xf0) | (0 if wire[3] & 0xf else 3)
    row['response_hex'] = wire.hex()
    edits.append(changed)
    changed = copy.deepcopy(second)
    row = changed[1][0]['rows'][3]
    wire = bytearray.fromhex(row['response_hex'])
    wire[3] |= 0x20
    row['response_hex'] = wire.hex()
    edits.append(changed)
    changed = copy.deepcopy(second)
    row = changed[1][0]['rows'][2]['peer']
    wire = row['response_hex']
    require('00000000' in wire, 'zero-denial TTL control marker missing')
    # Mutate the parsed SOA TTL field, leaving the synthetic packet otherwise intact.
    records = record_sections(bytes.fromhex(wire))[1]
    offset = records[0].offset - 6
    packet = bytearray.fromhex(wire)
    packet[offset + 3] = 1
    row['response_hex'] = packet.hex()
    edits.append(changed)
    changed = copy.deepcopy(second)
    row = changed[1][0]['rows'][2]['peer']
    packet = bytearray.fromhex(row['response_hex'])
    soa_record = record_sections(packet)[1][0]
    _, first_end = read_name(packet, soa_record.offset)
    _, second_end = read_name(packet, first_end)
    packet[second_end + 19] = 1
    row['response_hex'] = packet.hex()
    edits.append(changed)
    changed = copy.deepcopy(second)
    row = changed[1][0]['rows'][2]['peer']
    packet = bytearray.fromhex(row['response_hex'])
    soa_record = record_sections(packet)[1][0]
    owner_offset = soa_record.offset - 12
    require(packet[owner_offset:owner_offset + 2] == b'\xc0\x14',
            'zero-denial SOA owner control marker missing')
    packet[owner_offset + 1] = 12
    row['response_hex'] = packet.hex()
    edits.append(changed)
    changed = copy.deepcopy(second)
    row = changed[1][0]['rows'][2]['peer']
    packet = bytearray.fromhex(row['response_hex'])
    opt = record_sections(packet)[2][0]
    packet[opt.offset + 7] = 16
    row['response_hex'] = packet.hex()
    edits.append(changed)
    changed = copy.deepcopy(second)
    entries = changed[1][0]['rows'][2]['stored_after']
    require(entries, 'zero-denial retained control marker missing')
    entries[0]['scope'] = '203.0.113.0/24' if entries[0]['scope'] != '203.0.113.0/24' else '198.51.0.0/16'
    edits.append(changed)
    changed = copy.deepcopy(second)
    changed[1][0]['rows'][2]['peer_requests'] = 0
    edits.append(changed)
    changed = copy.deepcopy(second)
    changed[0]['peer_observer_control'] = False
    edits.append(changed)
    changed = copy.deepcopy(second)
    changed[0]['assemblies'][0]['sha256'] = '0' * 64
    edits.append(changed)
    reasons = ('peer ECS query or response differs', 'DNS response flags differ',
               'peer SOA TTL or minimum differs',
               'peer SOA TTL or minimum differs', 'SOA owner or type differs',
               'peer ECS address or option differs', 'retained duplicate ECS scope',
               'peer count differs', 'reference process or observer identity differs',
               'loaded assembly digest differs')
    for label, altered, expected in zip(CONTROLS, edits, reasons, strict=False):
        try:
            compare(first, altered, spec)
        except ValueError as error:
            require(expected in str(error),
                    f'zero-denial control rejected for wrong reason: {label}: {error}')
        else:
            raise ValueError(f'zero-denial control accepted: {label}')
    altered_source = copy.deepcopy(source)
    altered_source['runner_source_sha256'][OVERLAYS[0]] = '0' * 64
    try:
        source_check(altered_source, folder)
    except ValueError as error:
        require('runner source digest differs' in str(error),
                f'zero-denial source control rejected for wrong reason: {error}')
    else:
        raise ValueError(f'zero-denial control accepted: {CONTROLS[10]}')
    try:
        compare(first, first, spec)
    except ValueError as error:
        require('process identity reused' in str(error),
                f'zero-denial PID control rejected for wrong reason: {error}')
    else:
        raise ValueError(f'zero-denial control accepted: {CONTROLS[11]}')


def public_report(result, folder):
    def typed_trial(trial):
        return {'scenario': trial['scenario'], 'name': trial['name'],
                'initial_entries': trial['initial_entries'],
                'initial_stored': trial['initial_stored'],
                'before_covered': trial['before_covered'],
                'rows': [{'id': row['id'], 'client': row['client'],
                          'client_query_sha256': hashlib.sha256(
                              bytes.fromhex(row['query_hex'])).hexdigest(),
                          'client_response_sha256': hashlib.sha256(
                              bytes.fromhex(row['response_hex'])).hexdigest(),
                          'peer_requests': row['peer_requests'],
                          'peer_after_client': row['peer_after_client'],
                          'peer': None if row['peer'] is None else {
                              'typed': row['peer']['typed'],
                              'normalized_query_sha256': hashlib.sha256(bytes.fromhex(
                                  row['peer']['query_hex'])).hexdigest(),
                              'normalized_response_sha256': hashlib.sha256(bytes.fromhex(
                                  row['peer']['response_hex'])).hexdigest(),
                          }, 'stored_after': row['stored_after']}
                         for row in trial['rows']]}

    require(not (folder / 'poisoned.stdout').read_bytes() and
            'Reference assembly digest mismatch: DnsServerCore' in
            (folder / 'poisoned.stderr').read_text(),
            'zero-denial independent assembly digest rejection missing')
    return {'case': result['case'], 'input_sha256': result['input_sha256'],
            'source': result['source'], 'process_ids': result['process_ids'],
            'header': result['header'],
            'assembly_digest_rejection': {
                'changed': 'DnsServerCore SHA-256', 'rejected_before_capture': True,
                'stderr_sha256': sha(folder / 'poisoned.stderr')},
            'raw_capture_sha256': {part: sha(folder / f'reference-{part}.jsonl')
                                   for part in ('a', 'b')},
            'raw_comparison_sha256': sha(folder / 'comparison.json'),
            'result': [typed_trial(row) for row in result['result']],
            'repeat': [typed_trial(row) for row in result['repeat']],
            'controls_rejected': result['controls_rejected'],
            'reproduce': 'bash tools/reference/capture_resolver_ecs_zero_denial.sh'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    require(args.inputs.resolve() == INPUT, 'zero-denial frozen input path differs')
    source = json.loads((args.folder / 'provenance.json').read_bytes())
    source_check(source, args.folder)
    spec = json.loads(INPUT.read_bytes())
    first, second = [read_capture(args.folder / f'reference-{part}.jsonl')
                     for part in ('a', 'b')]
    result = compare(first, second, spec)
    controls(first, second, spec, source, args.folder)
    result.update({'case': spec['case'], 'input_sha256': sha(INPUT),
                   'source': source, 'controls_rejected': list(CONTROLS)})
    (args.folder / 'comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    public = public_report(result, args.folder)
    (args.folder / 'public-report.json').write_text(json.dumps(public, indent=2) + '\n')
    print(f"Zero-denial original pair matched in processes {result['process_ids']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
