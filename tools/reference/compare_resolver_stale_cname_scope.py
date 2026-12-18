#!/usr/bin/env python3
"""Compare two isolated pinned-original changed-CNAME stale-scope observations."""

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
    'tools/reference/ResolverStaleCnameScope/ResolverStaleCnameScope.csproj',
    'tools/reference/ResolverStaleCnameScope/Program.cs',
    'tools/reference/ResolverStaleCnameScope/ResolverStaleCnameScope.cs',
    'tools/reference/capture_resolver_stale_cname_scope.sh',
    'tools/reference/compare_resolver_stale_cname_scope.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-stale-cname-scope-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
CONTROLS = (
    'client query identity', 'peer query ECS source', 'peer request count',
    'direct cache scope', 'loaded assembly digest', 'process reuse',
    'source digest', 'peer observer control',
)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def inputs():
    path = ROOT / 'evidence/s05/resolver-stale-cname-scope-inputs.json'
    raw = path.read_bytes()
    spec = json.loads(raw)
    require(spec['case'] == 'S05-STALE-002'
            and spec['scenario'] == 'changed_cname_scope_after_stale_broad_a'
            and spec['name'] == 'changed-scope.lab.example'
            and spec['target'] == 'target.lab.example'
            and spec['broad_ecs'] == {'address': '198.51.0.0', 'source': 16}
            and spec['narrow_ecs'] == {'address': '198.51.100.0', 'source': 24}
            and spec['broad_scope'] == 16 and spec['narrow_scope'] == 24
            and spec['old_address'] == '192.0.2.16'
            and spec['target_address'] == '192.0.2.24'
            and spec['recovery_address'] == '192.0.2.99'
            and spec['prime_ttl'] == 1 and spec['cname_ttl'] == 0
            and spec['stale_refresh'] is True
            and spec['stale_window'] == 20 and spec['stale_wait_ms'] == 200
            and spec['refresh_wait_ms'] == 200
            and spec['forwarder_timeout_ms'] == 4000
            and spec['client_timeout_ms'] == 2500
            and spec['stale_answer_ttl'] == 30
            and spec['expiry_reset_ttl'] == 10
            and spec['first_expiry_wait_ms'] == 1200
            and spec['second_expiry_wait_ms'] == 200
            and spec['held_peer_ms'] == 450 and spec['quiet_ms'] == 120
            and spec['client_sources'] == ['127.0.0.31', '127.0.0.32']
            and spec['udp_limit'] == 1232 and spec['first_id'] == 29300
            and [step['id'] for step in spec['steps']] == [
                'prime-broad-a', 'changed-narrow-cname-zero-ttl',
                'after-changed-cname']
            and [step['source'] for step in spec['steps']] == [16, 24, 24]
            and [step['peer_scope'] for step in spec['steps']] == [16, 24, 24]
            and [step['peer_ttl'] for step in spec['steps']] == [1, 0, 60]
            and spec['steps'][1]['peer_kind'] == 'cname'
            and spec['steps'][1]['wait_before_ms'] == 1200
            and spec['steps'][2]['wait_before_ms'] == 200
            and spec['steps'][2]['peer_delay_ms'] == 450,
            'stale CNAME scope frozen input changed')
    return spec, raw


def expected_assemblies(spec):
    s00 = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_text())
    s04 = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_text())
    hashes = {row['identity']: row['sha256'] for row in s04['provenance']['assemblies']
              if row['identity'].split(',')[0] in (
                  'DnsServerCore', 'TechnitiumLibrary.Net', 'DnsServerCore.ApplicationCommon')}
    require(len(hashes) == 3 and all(
        hashes[next(identity for identity in hashes if identity.startswith(name + ', '))]
        == s00['build_sha256'][name]
        for name in ('DnsServerCore', 'TechnitiumLibrary.Net')),
        'stale CNAME scope assembly inventories disagree')
    hashes['BouncyCastle.Cryptography, Version=2.0.0.0, Culture=neutral, PublicKeyToken=072edcf4a5328938'] = spec['bouncy_castle_sha256']
    return hashes


def check_build(build, raw, *, current=True):
    commit = build.get('source_commit')
    require(type(commit) is str and re.fullmatch(r'[0-9a-f]{40}', commit)
            and set(build.get('source_sha256', {})) == set(SOURCES)
            and build.get('source_committed') is True
            and build.get('input_sha256') == hashlib.sha256(raw).hexdigest()
            and re.fullmatch(r'[0-9a-f]{64}', build.get('runner_dll_sha256', ''))
            and build.get('dotnet_sdk') == '10.0.405'
            and build.get('technitium_library_commit')
            == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and build.get('dns_server_commit')
            == '9c16176002f17d88a255180d2668169411dc39e7'
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, capture_output=True, check=False).returncode == 0,
            'stale CNAME scope build provenance changed')
    for source, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{source}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest,
                f'stale CNAME scope source digest changed: {source}')
        if current:
            require(sha(ROOT / source) == digest,
                    f'stale CNAME scope current source digest changed: {source}')


def check_header(header, spec):
    require(type(header.get('process')) is int and header['process'] > 0
            and header.get('runtime') == '10.0.16'
            and header.get('culture') == 'en-US'
            and header.get('path') == 'DnsServer UDP/Forwarder'
            and header.get('case_id') == spec['case']
            and header.get('peer_observer_control') is True
            and header.get('max_source') == 24
            and header.get('forwarder_peer') == '127.0.0.11:53011'
            and header.get('observation_ms') == spec['quiet_ms'],
            'stale CNAME scope process identity or peer observer changed')
    assemblies = header.get('assemblies')
    require(type(assemblies) is list and len(assemblies) == 4
            and {row['identity']: row['sha256'] for row in assemblies}
            == expected_assemblies(spec),
            'stale CNAME scope loaded assembly digest changed')


def ecs_from(packet):
    _, _, additional = record_sections(packet)
    ecs = []
    for opt in additional:
        require(opt.kind == 41 and opt.dns_class == 1232,
                'stale CNAME scope OPT changed')
        data = opt.data
        at = 0
        while at < len(data):
            require(at + 4 <= len(data), 'stale CNAME scope EDNS option truncated')
            code, length = struct.unpack_from('!HH', data, at)
            value = data[at + 4:at + 4 + length]
            require(len(value) == length, 'stale CNAME scope EDNS value truncated')
            if code == 8:
                require(len(value) >= 4 and value[0:2] in (b'\x00\x01', b'\x00\x02'),
                        'stale CNAME scope ECS family changed')
                bits = 32 if value[1] == 1 else 128
                source, scope = value[2], value[3]
                require(source <= bits and scope <= bits and len(value[4:]) == (source + 7) // 8,
                        'stale CNAME scope ECS length changed')
                padded = value[4:].ljust(bits // 8, b'\x00')
                ecs.append((str(ipaddress.ip_address(padded)), source, scope))
            at += 4 + length
    require(len(ecs) <= 1, 'stale CNAME scope duplicate ECS')
    return ecs[0] if ecs else None


def packet_fields(raw, *, name, ident=None, response=None):
    packet = bytes.fromhex(raw)
    require(len(packet) >= 12, 'stale CNAME scope DNS packet truncated')
    packet_id, flags, questions, _, _, _ = struct.unpack_from('!6H', packet)
    require((ident is None or packet_id == ident)
            and (response is None or bool(flags & 0x8000) == response)
            and questions == 1
            and packet[12:12 + len(question_wire(name))] == question_wire(name),
            'stale CNAME scope DNS ID, response flag or question changed')
    answers, authority, _ = record_sections(packet)
    parsed = []
    for record in answers:
        require(record.kind in (1, 5) and record.dns_class == 1,
                'stale CNAME scope unexpected answer type')
        if record.kind == 1:
            require(len(record.data) == 4, 'stale CNAME scope A data length changed')
            data = str(ipaddress.ip_address(record.data))
        else:
            data, end = read_name(packet, record.offset)
            require(end == record.offset + len(record.data),
                    'stale CNAME scope CNAME data length changed')
        parsed.append({'owner': record.owner, 'type': record.kind,
                       'ttl': record.ttl, 'data': data})
    return {'rcode': flags & 0xF, 'answers': parsed,
            'authority_types': [record.kind for record in authority],
            'ecs': ecs_from(packet)}


def peer_fields(peer, step, spec, *, target=False):
    require(type(peer) is dict and set(peer) == {'query_hex', 'response_hex', 'requester'},
            'stale CNAME scope peer observation missing')
    address, port = peer['requester'].rsplit(':', 1)
    require(address == '127.0.0.1' and port.isdecimal() and 0 < int(port) <= 65535,
            'stale CNAME scope peer requester changed')
    qname = spec['target'] if target else spec['name']
    request = packet_fields(peer['query_hex'], name=qname, response=False)
    response = packet_fields(peer['response_hex'], name=qname, response=True)
    expected_source = step['source']
    require(request['ecs'] is not None and request['ecs'][1] == expected_source,
            'stale CNAME scope peer query ECS source changed')
    require(response['ecs'] is not None and response['ecs'][2] == step['peer_scope'],
            'stale CNAME scope peer response ECS scope changed')
    return {'qname': qname, 'request_ecs': request['ecs'],
            'response_ecs': response['ecs'], 'answers': response['answers']}


def cache_records(records):
    require(type(records) is list, 'stale CNAME scope cache list missing')
    result = []
    for record in records:
        require(type(record) is dict and record.get('type') in (1, 5)
                and type(record.get('data')) is str and type(record.get('ttl')) is int
                and record.get('scope') in ('198.51.0.0/16', '198.51.100.0/24', None),
                'stale CNAME scope direct cache record or tag changed')
        result.append({k: record[k] for k in sorted(record)})
    return sorted(result, key=lambda row: (row['type'], row['scope'] or '', row['data']))


def check_trial(header, outcome, spec):
    check_header(header, spec)
    require(outcome.get('case') == spec['case']
            and type(outcome.get('rows')) is list and len(outcome['rows']) == 3
            and outcome.get('late_peer_request') is False,
            'stale CNAME scope result membership or late peer work changed')
    rows = []
    for index, (row, step) in enumerate(zip(outcome['rows'], spec['steps'], strict=True)):
        require(row.get('id') == step['id']
                and type(row.get('peer_requests')) is int
                and row['peer_requests'] in (0, 1, 2),
                'stale CNAME scope row identity or peer request count changed')
        ident = spec['first_id'] + index
        request = packet_fields(row['query_hex'], name=spec['name'], ident=ident,
                                response=False)
        expected = (step['address'], step['source'], 0)
        require(request['ecs'] == expected,
                'stale CNAME scope client query ECS changed')
        response = packet_fields(row['response_hex'], name=spec['name'], ident=ident,
                                 response=True)
        peer = row.get('peer')
        if step.get('peer_kind') == 'cname':
            require(type(peer) is dict and set(peer) == {'alias', 'target'}
                    and row['peer_requests'] == (2 if peer['target'] is not None else 1),
                    'stale CNAME scope CNAME target peer work changed')
            peers = [peer_fields(peer['alias'], step, spec)]
            if peer['target'] is not None:
                peers.append(peer_fields(peer['target'], step, spec, target=True))
        elif peer is None:
            require(row['peer_requests'] == 0,
                    'stale CNAME scope absent peer count changed')
            peers = []
        else:
            require(row['peer_requests'] == 1,
                    'stale CNAME scope peer count changed')
            peers = [peer_fields(peer, step, spec)]
        rows.append({'id': step['id'], 'request_ecs': request['ecs'],
                     'response': response, 'peer_requests': row['peer_requests'],
                     'peers': peers,
                     'client_before_peer_reply': row.get('client_before_peer_reply'),
                     'retained_after': cache_records(row.get('retained_after'))})
    return {'rows': rows, 'before_last': cache_records(outcome.get('retained')),
            'late_peer_request': False}


def compare(first, second, spec):
    left = check_trial(*first, spec)
    right = check_trial(*second, spec)
    check_observation(left, spec)
    check_observation(right, spec)
    require(first[0]['process'] != second[0]['process'],
            'stale CNAME scope process reused')
    require(left == right, 'stale CNAME scope independent typed outcome changed')
    return left


def check_observation(result, spec):
    rows = result['rows']
    def response_matches(actual, expected):
        return {**actual, 'ecs': tuple(actual['ecs']) if actual['ecs'] else None} == expected
    require([row['peer_requests'] for row in rows] == [1, 2, 1]
            and rows[2]['client_before_peer_reply'] is True,
            'stale CNAME scope peer work or early stale ordering changed')
    require(response_matches(rows[0]['response'], {
        'rcode': 0, 'answers': [{'owner': spec['name'], 'type': 1,
                                'ttl': 1, 'data': spec['old_address']}],
        'authority_types': [], 'ecs': ('198.51.0.0', 16, 16),
    }), 'stale CNAME scope broad prime client answer changed')
    require(response_matches(rows[1]['response'], {
        'rcode': 0, 'answers': [
            {'owner': spec['name'], 'type': 5, 'ttl': 30, 'data': spec['target']},
            {'owner': spec['target'], 'type': 1, 'ttl': 30,
             'data': spec['target_address']}],
        'authority_types': [], 'ecs': ('198.51.100.0', 24, 24),
    }), 'stale CNAME scope changed client answer changed')
    require(response_matches(rows[2]['response'], {
        'rcode': 0, 'answers': [{'owner': spec['name'], 'type': 1,
                                'ttl': 30, 'data': spec['old_address']}],
        'authority_types': [], 'ecs': ('198.51.100.0', 24, 16),
    }), 'stale CNAME scope old broad fallback client answer changed')
    require([peer['answers'] for peer in rows[1]['peers']] == [
        [{'owner': spec['name'], 'type': 5, 'ttl': 0, 'data': spec['target']}],
        [{'owner': spec['target'], 'type': 1, 'ttl': 0,
          'data': spec['target_address']}],
    ] and rows[2]['peers'][0]['answers'] == [
        {'owner': spec['name'], 'type': 1, 'ttl': 60,
         'data': spec['recovery_address']}],
        'stale CNAME scope peer answer kind or TTL changed')
    broad = {'data': spec['old_address'], 'expired': True,
             'scope': '198.51.0.0/16', 'ttl': 30, 'type': 1}
    narrow = {'data': spec['target'] + '.', 'expired': True,
              'scope': '198.51.100.0/24', 'ttl': 30, 'type': 5}
    def compact(records):
        return [{key: row[key] for key in broad} for row in records]
    require(result['before_last'] == [broad, narrow]
            and all(compact(row['retained_after']) == [broad, narrow]
                    and [record['original_ttl'] for record in row['retained_after']] == [1, 0]
                    and all(record['stale'] is True for record in row['retained_after'])
                    for row in rows[1:]),
            'stale CNAME scope direct broad/narrow cache records changed')


def negative_controls(first, second, build, raw, spec):
    accepted = []

    def reject(label, reason, changed=None, changed_build=None):
        try:
            if changed_build is not None:
                check_build(changed_build, raw)
            else:
                compare(first, changed, spec)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
            accepted.append(label)
        else:
            raise ValueError(f'stale CNAME scope mutation accepted: {label}')

    bad = copy.deepcopy(second)
    wire = bad[1]['rows'][0]['query_hex']
    bad[1]['rows'][0]['query_hex'] = '0000' + wire[4:]
    reject(CONTROLS[0], 'DNS ID, response flag or question', bad)

    bad = copy.deepcopy(second)
    wire = bad[1]['rows'][0]['peer']['query_hex']
    old = ecs_option(ipaddress.ip_address('198.51.0.0'), 16, 0).hex()
    changed = ecs_option(ipaddress.ip_address('198.51.0.0'), 15, 0).hex()
    require(wire.count(old) == 1, 'stale CNAME scope ECS mutation target missing')
    bad[1]['rows'][0]['peer']['query_hex'] = wire.replace(old, changed)
    reject(CONTROLS[1], 'peer query ECS source changed', bad)

    bad = copy.deepcopy(second)
    bad[1]['rows'][2]['peer_requests'] = 0
    reject(CONTROLS[2], 'peer count changed', bad)

    bad = copy.deepcopy(second)
    bad[1]['retained'][0]['scope'] = None
    reject(CONTROLS[3], 'direct broad/narrow cache records changed', bad)

    bad = copy.deepcopy(second)
    bad[0]['assemblies'][0]['sha256'] = '0' * 64
    reject(CONTROLS[4], 'loaded assembly digest changed', bad)

    bad = copy.deepcopy(second)
    bad[0]['process'] = first[0]['process']
    reject(CONTROLS[5], 'process reused', bad)

    bad = copy.deepcopy(build)
    first_source = SOURCES[0]
    bad['source_sha256'][first_source] = '0' * 64
    reject(CONTROLS[6], 'source digest changed', changed_build=bad)

    bad = copy.deepcopy(second)
    bad[0]['peer_observer_control'] = False
    reject(CONTROLS[7], 'process identity or peer observer changed', bad)
    return accepted


def read_trial(path):
    lines = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    require(len(lines) == 2, 'stale CNAME scope process output changed')
    return lines


def validate_report(report, *, current=True):
    spec, raw = inputs()
    require(report.get('case') == spec['case']
            and report.get('scenario') == spec['scenario']
            and report.get('normalization')
            == 'peer DNS IDs and UDP source ports are omitted; client IDs and typed packet/cache fields are retained'
            and type(report.get('process_ids')) is list
            and len(report['process_ids']) == len(set(report['process_ids'])) == 2
            and report.get('controls_rejected') == list(CONTROLS),
            'stale CNAME scope report identity, independence or controls changed')
    check_build(report['build'], raw, current=current)
    check_observation(report['comparison'], spec)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('record', type=Path, nargs='?')
    parser.add_argument('inputs_path', type=Path, nargs='?')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.report:
        require(args.record is None and args.inputs_path is None,
                'stale CNAME scope report mode takes no capture directory')
        validate_report(json.loads(args.report.read_bytes()))
        print(f'stale CNAME scope report passed: {args.report}')
        return
    require(args.record is not None and args.inputs_path is not None,
            'stale CNAME scope capture mode needs record directory and inputs')
    spec, raw = inputs()
    require(args.inputs_path.read_bytes() == raw, 'stale CNAME scope input path changed')
    build = json.loads((args.record / 'provenance.json').read_text())
    check_build(build, raw)
    require(sha(args.record / 'bin/ResolverStaleCnameScope.dll') == build['runner_dll_sha256'],
            'stale CNAME scope executed runner DLL changed')
    first = read_trial(args.record / 'a/reference.jsonl')
    second = read_trial(args.record / 'b/reference.jsonl')
    comparison = compare(first, second, spec)
    controls = negative_controls(first, second, build, raw, spec)
    report = {'case': spec['case'], 'scenario': spec['scenario'],
              'build': build, 'process_ids': [first[0]['process'], second[0]['process']],
              'comparison': comparison, 'controls_rejected': controls,
              'normalization': 'peer DNS IDs and UDP source ports are omitted; client IDs and typed packet/cache fields are retained'}
    (args.record / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    validate_report(report)
    print(json.dumps({'report': str(args.record / 'report.json'),
                      'process_ids': report['process_ids'],
                      'peer_requests': [row['peer_requests'] for row in comparison['rows']],
                      'client_answers': [row['response']['answers'] for row in comparison['rows']],
                      'before_last_cache': comparison['before_last']}, indent=2))


if __name__ == '__main__':
    main()
