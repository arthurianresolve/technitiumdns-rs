#!/usr/bin/env python3
"""Compare a bounded original ECS broad-refresh schedule in two processes."""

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
from policy_report_wire import record_sections


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-stale-broad-fallback-inputs.json'
SOURCES = (
    'tools/reference/ResolverReply/ResolverReply.csproj',
    'tools/reference/ResolverReply/Program.cs',
    'tools/reference/ResolverReply/ResolverEcsOverlapLive.cs',
    'tools/reference/capture_resolver_stale_broad_fallback.sh',
    'tools/reference/compare_resolver_stale_broad_fallback.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-stale-broad-fallback-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
CONTROLS = (
    'client A bytes changed', 'peer A bytes changed', 'peer count changed',
    'retained scope changed', 'observer disabled', 'assembly digest changed',
    'source digest changed', 'process identity reused',
)
IDS = ('prime-live-narrow', 'prime-short-lived-broad', 'refresh-broad-zero',
       'read-covered-narrow', 'read-broad-after-zero')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def assemblies():
    s00 = json.loads((ROOT / SOURCES[-2]).read_bytes())['build_sha256']
    s04 = json.loads((ROOT / SOURCES[-1]).read_bytes())['provenance']['assemblies']
    common = next(row for row in s04 if row['identity'].startswith(
        'DnsServerCore.ApplicationCommon, '))
    return {
        'DnsServerCore': s00['DnsServerCore'],
        'TechnitiumLibrary.Net': s00['TechnitiumLibrary.Net'],
        'DnsServerCore.ApplicationCommon': common['sha256'],
    }


def source_check(source, *, folder=None):
    commit = source.get('source_commit')
    digests = source.get('source_sha256')
    require(type(commit) is str and len(commit) == 40
            and type(digests) is dict and set(digests) == set(SOURCES)
            and source.get('dotnet_sdk') == '10.0.405'
            and source.get('technitium_library_commit') ==
            'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and source.get('dns_server_commit') ==
            '9c16176002f17d88a255180d2668169411dc39e7'
            and type(source.get('runner_dll_sha256')) is str
            and len(source['runner_dll_sha256']) == 64,
            'broad-fallback source identity differs')
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=ROOT, capture_output=True, check=False).returncode == 0,
            'broad-fallback source commit is not an ancestor')
    for path in SOURCES:
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digests[path]
                and (folder is None or sha(ROOT / path) == digests[path]),
                f'broad-fallback source digest differs: {path}')
    if folder is not None:
        require(source['runner_dll_sha256'] == sha(folder / 'bin/ResolverReply.dll'),
                'broad-fallback executed DLL digest differs')


def header_check(header, spec):
    require(type(header.get('process')) is int and header['process'] > 0
            and header.get('runtime') == '10.0.16'
            and header.get('culture') == 'en-US'
            and header.get('path') == 'DnsServer UDP/Forwarder'
            and header.get('case_id') == spec['case']
            and header.get('peer_observer_control') is True
            and header.get('max_source') == spec['max_source'] == 24
            and header.get('forwarder_peer') == '127.0.0.11:53011'
            and header.get('observation_ms') == spec['observation_ms'] == 100,
            'broad-fallback reference process or observer identity differs')
    found = header.get('assemblies')
    known = assemblies()
    require(type(found) is list and len(found) == 3
            and {row['identity'].split(', ', 1)[0]: row['sha256'] for row in found} == known,
            'broad-fallback loaded assembly digest differs')


def state(rows, *, after):
    require(type(rows) is list and len(rows) <= 3,
            'broad-fallback retained state is untyped')
    result = []
    for row in rows:
        require(type(row) is dict and row.get('scope') in
                ('198.51.0.0/16', '198.51.100.0/24')
                and row.get('address') in
                ('192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4', '192.0.2.9')
                and type(row.get('ttl')) is int and 0 <= row['ttl'] <= 60
                and type(row.get('expired')) is bool,
                'broad-fallback retained cache tag or TTL differs')
        item = dict(row)
        if after:
            require(type(item.get('original_ttl')) is int
                    and 0 <= item['original_ttl'] <= 60
                    and type(item.get('stale')) is bool,
                    'broad-fallback retained stale metadata is untyped')
        result.append(item)
    require(len({item['scope'] for item in result}) == len(result),
            'broad-fallback retained duplicate scope')
    return result


def query_wire(row, step, spec, index):
    ident = spec['first_id'] + index
    name = question_wire(spec['name'])
    client = ipaddress.ip_address(step['address'])
    option = ecs_option(client, step['source'], 0)
    expected = (struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + name
                + struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, len(option))
                + option)
    require(bytes.fromhex(row['query_hex']) == expected,
            'broad-fallback exact client query differs')


def response_wire(row, step, spec, index):
    wire = bytes.fromhex(row['response_hex'])
    name = question_wire(spec['name'])
    require(len(wire) >= 12 + len(name) and
            struct.unpack_from('!6H', wire) ==
            (spec['first_id'] + index, 0x8180, 1, 1, 0, 1) and
            wire[12:12 + len(name)] == name,
            'broad-fallback client reply header differs')
    answers, authority, additional = record_sections(wire)
    require(len(answers) == 1 and not authority and len(additional) == 1,
            'broad-fallback client reply section count differs')
    answer, = answers
    require(answer.owner == spec['name'] and answer.kind == 1
            and answer.dns_class == 1 and 0 <= answer.ttl <= 60
            and len(answer.data) == 4,
            'broad-fallback client A record differs')
    address = str(ipaddress.IPv4Address(answer.data))
    require(address in {item['peer_answer'] for item in spec['steps']},
            'broad-fallback client A outside controlled peer answers')
    opt, = additional
    client = ipaddress.ip_address(step['address'])
    require(opt.owner == '' and opt.kind == 41
            and opt.dns_class == spec['udp_limit'] and opt.ttl == 0,
            'broad-fallback client OPT header differs')
    options = []
    offset = 0
    while offset < len(opt.data):
        require(offset + 4 <= len(opt.data), 'broad-fallback EDNS option truncated')
        code, length = struct.unpack_from('!HH', opt.data, offset)
        value = opt.data[offset + 4:offset + 4 + length]
        require(len(value) == length, 'broad-fallback EDNS option value truncated')
        options.append((code, value))
        offset += 4 + length
    require(len(options) in (1, 2) and options[0][0] == 8
            and all(code == 15 for code, _ in options[1:]),
            'broad-fallback client EDNS option set differs')
    ecs = struct.pack('!HH', 8, len(options[0][1])) + options[0][1]
    source_scope = next(((source, scope) for source in (spec['max_source'], step['source'])
                         for scope in range(33)
                         if ecs == ecs_option(client, source, scope)), None)
    require(source_scope is not None, 'broad-fallback client ECS differs')
    ede = []
    for _, value in options[1:]:
        require(len(value) >= 2, 'broad-fallback client EDE truncated')
        ede.append({'code': int.from_bytes(value[:2], 'big'),
                    'text': value[2:].decode('utf-8')})
    return {'rcode': 0, 'answer': address, 'ttl': answer.ttl,
            'ecs_source': source_scope[0], 'ecs_scope': source_scope[1], 'ede': ede}


def peer_wire(peer, step, spec):
    query = bytes.fromhex(peer['query_hex'])
    reply = bytes.fromhex(peer['response_hex'])
    require(len(query) >= 2 and len(reply) >= 2 and query[:2] == reply[:2],
            'broad-fallback peer transaction ID differs')
    ident = struct.unpack_from('!H', query)[0]
    name = question_wire(spec['name'])
    client = ipaddress.ip_address(step['address'])
    option = ecs_option(client, spec['max_source'], 0)
    expected_query = (struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + name
                      + struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, len(option))
                      + option)
    require(query == expected_query, 'broad-fallback peer ECS query differs')
    require(len(reply) >= 12 + len(name) and
            struct.unpack_from('!6H', reply) == (ident, 0x8180, 1, 1, 0, 1)
            and reply[12:12 + len(name)] == name,
            'broad-fallback peer reply header differs')
    answers, authority, additionals = record_sections(reply)
    require(len(answers) == 1 and not authority and len(additionals) == 1,
            'broad-fallback peer reply section count differs')
    answer, = answers
    require(answer.owner == spec['name'] and answer.kind == 1
            and answer.dns_class == 1 and answer.ttl == step['peer_ttl']
            and answer.data == ipaddress.ip_address(step['peer_answer']).packed,
            'broad-fallback injected peer A differs')
    opt, = additionals
    require(opt.owner == '' and opt.kind == 41 and opt.dns_class == spec['udp_limit']
            and opt.ttl == 0 and opt.data ==
            ecs_option(client, spec['max_source'], step['peer_scope']),
            'broad-fallback injected peer ECS differs')
    source, port = peer['requester'].rsplit(':', 1)
    require(source == '127.0.0.1' and port.isdecimal()
            and 1 <= int(port) <= 65535,
            'broad-fallback peer UDP source differs')
    return {'query_hex': (b'\0\0' + query[2:]).hex(),
            'response_hex': (b'\0\0' + reply[2:]).hex(),
            'requester': '127.0.0.1:*', 'answer': step['peer_answer'],
            'ttl': step['peer_ttl'], 'scope': step['peer_scope']}


def trial_check(trial, spec):
    require(trial.get('case') == spec['case'] == 'S05-STALE-SCOPE-BROAD'
            and trial.get('wait_before_lookup_ms') == spec['wait_before_lookup_ms'] == 1100
            and [step['id'] for step in spec['steps']] == list(IDS)
            and len(trial.get('rows', [])) == len(IDS),
            'broad-fallback fixture or row membership differs')
    typed = []
    for index, (row, step) in enumerate(zip(trial['rows'], spec['steps'], strict=True)):
        require(row.get('id') == step['id'], 'broad-fallback row order differs')
        query_wire(row, step, spec, index)
        response = response_wire(row, step, spec, index)
        count = row.get('peer_requests')
        require(type(count) is int and count in (0, 1)
                and (row.get('peer') is None) == (count == 0)
                and (not step['require_peer'] or count == 1),
                'broad-fallback peer work differs')
        peer = peer_wire(row['peer'], step, spec) if count else None
        typed.append({'id': step['id'], 'client': response, 'peer_requests': count,
                      'peer': peer, 'retained_after': state(row['retained_after'], after=True)})
    return {'rows': typed, 'retained_before_refresh': state(trial['retained'], after=False)}


def same_typed(first, second):
    left = copy.deepcopy(first)
    right = copy.deepcopy(second)
    def remove_ttls(result):
        values = []
        for row in result['rows']:
            values.append(row['client'].pop('ttl'))
            for record in row['retained_after']:
                values.append(record.pop('ttl'))
        for record in result['retained_before_refresh']:
            values.append(record.pop('ttl'))
        return values
    left_ttls = remove_ttls(left)
    right_ttls = remove_ttls(right)
    require(left == right, 'broad-fallback independent typed outcomes differ')
    require(len(left_ttls) == len(right_ttls) and
            all(abs(a - b) <= 2 for a, b in zip(left_ttls, right_ttls, strict=True)),
            'broad-fallback independent TTLs exceed two-second bound')


def compare(first, second, spec):
    left, first_rows = first
    right, second_rows = second
    require(type(left.get('process')) is int and type(right.get('process')) is int
            and left['process'] > 0 and right['process'] > 0
            and left['process'] != right['process'],
            'broad-fallback process identity reused')
    header_check(left, spec)
    header_check(right, spec)
    require({key: value for key, value in left.items() if key != 'process'} ==
            {key: value for key, value in right.items() if key != 'process'},
            'broad-fallback process provenance differs')
    require(len(first_rows) == len(second_rows) == 1,
            'broad-fallback trial count differs')
    first_typed = trial_check(first_rows[0], spec)
    second_typed = trial_check(second_rows[0], spec)
    same_typed(first_typed, second_typed)
    return {'process_ids': [left['process'], right['process']],
            'header': {key: value for key, value in left.items() if key != 'process'},
            'result': first_typed, 'repeat': second_typed,
            'ttl_comparison': 'same typed state; each paired TTL within two seconds'}


def controls(first, second, spec, source):
    edits = []
    changed = copy.deepcopy(second)
    wire = changed[1][0]['rows'][0]['response_hex']
    require(wire.count('c0000201') == 1, 'broad-fallback client control marker missing')
    changed[1][0]['rows'][0]['response_hex'] = wire.replace('c0000201', 'c0000263')
    edits.append(changed)
    changed = copy.deepcopy(second)
    wire = changed[1][0]['rows'][0]['peer']['response_hex']
    require(wire.count('c0000201') == 1, 'broad-fallback peer control marker missing')
    changed[1][0]['rows'][0]['peer']['response_hex'] = wire.replace('c0000201', 'c0000263')
    edits.append(changed)
    changed = copy.deepcopy(second)
    changed[1][0]['rows'][0]['peer_requests'] = 0
    edits.append(changed)
    changed = copy.deepcopy(second)
    state_rows = changed[1][0]['rows'][0]['retained_after']
    if state_rows:
        state_rows[0]['scope'] = ('198.51.0.0/16' if
                                  state_rows[0]['scope'] != '198.51.0.0/16'
                                  else '198.51.100.0/24')
    else:
        state_rows.append({'scope': '198.51.100.0/24', 'address': '192.0.2.1',
                           'ttl': 60, 'original_ttl': 60, 'stale': False,
                           'expired': False})
    edits.append(changed)
    changed = copy.deepcopy(second)
    changed[0]['peer_observer_control'] = False
    edits.append(changed)
    changed = copy.deepcopy(second)
    changed[0]['assemblies'][0]['sha256'] = '0' * 64
    edits.append(changed)
    for label, altered in zip(CONTROLS, edits, strict=False):
        try:
            compare(first, altered, spec)
        except ValueError:
            pass
        else:
            raise ValueError(f'broad-fallback control accepted: {label}')
    altered_source = copy.deepcopy(source)
    altered_source['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        source_check(altered_source)
    except ValueError:
        pass
    else:
        raise ValueError(f'broad-fallback control accepted: {CONTROLS[6]}')
    try:
        compare(first, first, spec)
    except ValueError:
        pass
    else:
        raise ValueError(f'broad-fallback control accepted: {CONTROLS[7]}')


def report(folder, spec):
    source = json.loads((folder / 'provenance.json').read_bytes())
    source_check(source, folder=folder)
    first, second = [read_capture(folder / f'reference-{part}.jsonl') for part in ('a', 'b')]
    result = compare(first, second, spec)
    controls(first, second, spec, source)
    result.update({'case': spec['case'], 'input_sha256': sha(INPUT),
                   'source': source, 'controls_rejected': list(CONTROLS)})
    (folder / 'comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def validate_report(path):
    spec = json.loads(INPUT.read_bytes())
    result = json.loads(Path(path).read_bytes())
    source_check(result['source'])
    header_check({**result['header'], 'process': result['process_ids'][0]}, spec)
    require(result.get('case') == spec['case'] and result.get('input_sha256') == sha(INPUT)
            and len(result.get('process_ids', [])) == 2
            and all(type(pid) is int and pid > 0 for pid in result['process_ids'])
            and result['process_ids'][0] != result['process_ids'][1]
            and result.get('controls_rejected') == list(CONTROLS)
            and len(result['result']['rows']) == len(IDS)
            and len(result['repeat']['rows']) == len(IDS)
            and result.get('ttl_comparison') ==
            'same typed state; each paired TTL within two seconds',
            'broad-fallback stored report identity differs')
    same_typed(result['result'], result['repeat'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', nargs='?', type=Path)
    parser.add_argument('inputs', nargs='?', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.report:
        validate_report(args.report)
        print('Broad-fallback original report verified offline.')
        return
    require(args.folder and args.inputs and args.inputs.resolve() == INPUT,
            'broad-fallback comparison requires run folder and frozen inputs')
    result = report(args.folder, json.loads(INPUT.read_bytes()))
    print(f"Broad-fallback original pair matched in processes {result['process_ids']}")
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
