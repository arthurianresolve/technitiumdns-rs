#!/usr/bin/env python3
"""Normalize two bounded original-server same-key waiter observations."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import subprocess

from compare_policy_lists import read_capture, require
from policy_report_wire import read_name, record_sections


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-waiter-cap-inputs.json'
REFERENCE = ROOT / 'evidence/s05/resolver-waiter-cap-reference.json'
SOURCES = (
    'tools/reference/ResolverWaiterCap/ResolverWaiterCap.csproj',
    'tools/reference/ResolverWaiterCap/Program.cs',
    'tools/reference/capture_resolver_waiter_cap.sh',
    'tools/reference/compare_resolver_waiter_cap.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-waiter-cap-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
EXPECTED_INPUT = {
    'case': 'S05-WAITER-CAP', 'path': 'original_forwarder_same_key',
    'listen': '127.0.0.1:54073', 'peer': '127.0.0.12:8854',
    'name': 'held.waiter.example', 'first_id': 32500, 'udp_limit': 1232,
    'answer': '192.0.2.73', 'ttl': 60, 'same_key_callers': 3,
    'hold_ms': 150, 'quiet_ms': 100, 'client_timeout_ms': 3000,
    'forwarder_timeout_ms': 1000,
}
CONTROLS = (
    'held task map changed', 'warm result changed', 'peer answer changed',
    'late peer work changed', 'loaded assembly digest changed',
    'runner source digest changed', 'reference process reused',
)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def provenance(build, *, record=None):
    commit = build['source_commit']
    require(len(commit) == 40 and bytes.fromhex(commit)
            and set(build['source_sha256']) == set(SOURCES)
            and build['dotnet_sdk'] == '10.0.405'
            and build['technitium_library_commit'] == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and build['dns_server_commit'] == '9c16176002f17d88a255180d2668169411dc39e7'
            and len(build['runner_dll_sha256']) == 64
            and bytes.fromhex(build['runner_dll_sha256']),
            'waiter build provenance differs')
    if record is not None:
        require(build['runner_dll_sha256'] == sha(record / 'bin/ResolverWaiterCap.dll'),
                'waiter executed runner digest changed')
    for path, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              check=False, capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest,
                f'waiter committed source changed: {path}')


def header_matches(header, spec):
    require(header['path'] == spec['path'] and header['case_id'] == spec['case']
            and header['runtime'] == '10.0.16' and header['culture'] == 'en-US'
            and header['peer_observer_control'] is True
            and header['processors'] == header['active_limit'] == 1
            and type(header['queue_limit']) is int and header['queue_limit'] >= 0
            and header['hold_ms'] == spec['hold_ms']
            and header['quiet_ms'] == spec['quiet_ms']
            and header['netns'] != header['parent_netns'],
            'waiter reference runtime or isolation differs')
    assemblies = header['assemblies']
    names = [item['identity'].split(', ', 1)[0] for item in assemblies]
    require(len(assemblies) == 3 and set(names) ==
            {'DnsServerCore', 'TechnitiumLibrary.Net', 'DnsServerCore.ApplicationCommon'},
            'waiter loaded assembly identities differ')
    manifest = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_bytes())
    common = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_bytes())
    expected = dict(manifest['build_sha256'])
    expected['DnsServerCore.ApplicationCommon'] = next(
        item['sha256'] for item in common['provenance']['assemblies']
        if item['identity'].startswith('DnsServerCore.ApplicationCommon, '))
    require(all(item['sha256'] == expected[item['identity'].split(', ', 1)[0]]
                for item in assemblies), 'waiter loaded assembly digest differs')


def dns_packet(wire, name, ident=None, *, response=None):
    require(len(wire) >= 12, 'waiter DNS packet truncated')
    packet_id, flags, qd, an, ns, ar = struct.unpack_from('!6H', wire)
    qname, end = read_name(wire, 12)
    require(qd == 1 and qname == name and end + 4 <= len(wire)
            and wire[end:end + 4] == b'\x00\x01\x00\x01'
            and (ident is None or packet_id == ident)
            and (response is None or bool(flags & 0x8000) == response)
            and flags & 0x7800 == 0,
            'waiter DNS transaction, opcode or question differs')
    sections = record_sections(wire)
    require(len(sections[0]) == an and len(sections[1]) == ns and len(sections[2]) == ar,
            'waiter DNS section counts differ')
    return flags, sections


def query(wire, name, ident, limit, *, peer=False):
    flags, (answers, authorities, additions) = dns_packet(wire, name, ident, response=False)
    require(flags & 0x0100 and not answers and not authorities and len(additions) <= 1,
            'waiter request flags or sections differ')
    if not peer:
        require(len(additions) == 1 and additions[0].kind == 41
                and additions[0].dns_class == limit and additions[0].ttl == 0
                and additions[0].data == b'',
                'waiter client EDNS query differs')
    elif additions:
        require(additions[0].kind == 41 and additions[0].data == b'',
                'waiter peer query options differ')
    return flags


def reply(value, name, ident, address, ttl):
    require(value['id'] == ident and value['kind'] in ('response', 'error', 'uncorrelated'),
            'waiter client outcome identity differs')
    if value['kind'] == 'error':
        require(type(value['category']) is str and value['category'],
                'waiter error category missing')
        return {'kind': 'error', 'category': value['category']}
    wire = bytes.fromhex(value['wire_hex'])
    flags, (answers, authorities, additions) = dns_packet(
        wire, name, ident if value['kind'] == 'response' else None, response=True)
    if value['kind'] == 'uncorrelated':
        return {'kind': 'uncorrelated', 'rcode': flags & 15}
    if flags & 15 == 0 and len(answers) == 1:
        record = answers[0]
        require(record.owner == name and record.kind == 1 and record.dns_class == 1
                and len(record.data) == 4 and 0 < record.ttl <= ttl,
                'waiter client A answer differs')
        actual = str(ipaddress.IPv4Address(record.data))
    else:
        actual = None
    require(not (flags & 0x0200), 'waiter client reply unexpectedly truncated')
    return {'kind': 'response', 'rcode': flags & 15, 'address': actual,
            'answer_count': len(answers), 'authority_count': len(authorities),
            'additional_count': len(additions)}


def validate_run(capture, spec):
    header, rows = capture
    header_matches(header, spec)
    require(type(header['process']) is int and header['process'] > 0
            and len(rows) == 1, 'waiter reference process or trial count differs')
    row = rows[0]
    require(row['case_id'] == spec['case'] and len(row['client_queries']) == 3
            and len(row['replies']) == 3
            and row['peer_requester'].startswith('127.0.0.1:'),
            'waiter reference trial shape differs')
    name = spec['name']
    for index, value in enumerate(row['client_queries']):
        query(bytes.fromhex(value), name, spec['first_id'] + index, spec['udp_limit'])
    peer_wire = bytes.fromhex(row['peer_query_hex'])
    peer_id = int.from_bytes(peer_wire[:2], 'big')
    query(peer_wire, name, peer_id, spec['udp_limit'], peer=True)
    response_wire = bytes.fromhex(row['peer_response_hex'])
    flags, (answers, authorities, additions) = dns_packet(response_wire, name, peer_id,
                                                           response=True)
    require(flags & 15 == 0 and len(answers) == 1 and not authorities
            and answers[0].owner == name and answers[0].kind == 1
            and answers[0].dns_class == 1 and answers[0].ttl == spec['ttl']
            and answers[0].data == ipaddress.IPv4Address(spec['answer']).packed
            and len(additions) <= 1,
            'waiter injected peer A answer differs')
    for option in additions:
        require(option.kind == 41 and option.data == b'',
                'waiter peer response options differ')
    held = row['held']
    require(type(held['task_map_count']) is int and held['task_map_count'] >= 0
            and type(held['queue_count']) is int and held['queue_count'] >= 0
            and type(held['client_sockets_without_reply']) is int
            and 0 <= held['client_sockets_without_reply'] <= 3
            and type(held['additional_peer_datagrams']) is bool
            and spec['hold_ms'] - 10 <= held['elapsed_ms'] <= spec['hold_ms'] + 1000,
            'waiter held-period accounting differs')
    client = [reply(value, name, spec['first_id'] + index, spec['answer'], spec['ttl'])
              for index, value in enumerate(row['replies'])]
    query(bytes.fromhex(row['warm_query_hex']), name, spec['first_id'] + 3,
          spec['udp_limit'])
    warm = reply(row['warm_reply'], name, spec['first_id'] + 3,
                 spec['answer'], spec['ttl'])
    require(type(row['late_peer_datagrams']) is int and 0 <= row['late_peer_datagrams'] <= 4
            and type(row['tasks_after']) is int and row['tasks_after'] >= 0
            and type(row['queue_after']) is int and row['queue_after'] >= 0
            and type(row['cache_entries']) is int and row['cache_entries'] >= 0,
            'waiter post-release accounting differs')
    bounded_shared_outcome_observed = (
        held['task_map_count'] == 1 and held['queue_count'] == 0
        and held['client_sockets_without_reply'] == 3
        and held['additional_peer_datagrams'] is False
        and all(value['kind'] == 'response' and value['rcode'] == 0
                and value['address'] == spec['answer']
                and value['answer_count'] == 1 and value['authority_count'] == 0
                for value in client)
        and len({value['additional_count'] for value in client}) == 1
        and warm['kind'] == 'response' and warm['rcode'] == 0
        and warm['address'] == spec['answer']
        and row['late_peer_datagrams'] == 0 and row['tasks_after'] == 0
        and row['queue_after'] == 0)
    return {'held': {key: held[key] for key in ('task_map_count', 'queue_count',
            'client_sockets_without_reply', 'additional_peer_datagrams')},
            'client': client, 'warm': warm,
            'late_peer_datagrams': row['late_peer_datagrams'],
            'tasks_after': row['tasks_after'], 'queue_after': row['queue_after'],
            'cache_entries': row['cache_entries'],
            'bounded_shared_outcome_observed': bounded_shared_outcome_observed,
            'direct_waiter_attachment_observed': False}


def compare(first, second, spec):
    require(first[0]['process'] != second[0]['process'],
            'waiter reference processes were reused')
    left = validate_run(first, spec)
    right = validate_run(second, spec)
    require(left == right, 'waiter independent observations differ')
    return left


def reject_controls(first, second, spec, build):
    checks = []
    def change_peer_answer(row):
        wire = row['peer_response_hex']
        require(wire.count('c0000249') == 1,
                'waiter peer answer control marker missing or repeated')
        row['peer_response_hex'] = wire.replace('c0000249', 'c000024a', 1)

    mutations = [
        ('held task map changed', lambda row: row['held'].__setitem__('task_map_count',
            row['held']['task_map_count'] + 1)),
        ('warm result changed', lambda row: row['warm_reply'].update(
            kind='error', category='mutated-control')),
        ('peer answer changed', change_peer_answer),
        ('late peer work changed', lambda row: row.__setitem__('late_peer_datagrams',
            row['late_peer_datagrams'] + 1)),
    ]
    for label, mutate in mutations:
        altered = copy.deepcopy(second)
        mutate(altered[1][0])
        try:
            compare(first, altered, spec)
        except (ValueError, KeyError, TypeError):
            checks.append(label)
        else:
            raise ValueError(f'waiter negative control accepted: {label}')
    altered = copy.deepcopy(second)
    altered[0]['assemblies'][0]['sha256'] = '0' * 64
    try:
        compare(first, altered, spec)
    except ValueError:
        checks.append('loaded assembly digest changed')
    else:
        raise ValueError('waiter loaded assembly negative control accepted')
    altered_build = copy.deepcopy(build)
    altered_build['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        provenance(altered_build)
    except ValueError:
        checks.append('runner source digest changed')
    else:
        raise ValueError('waiter source negative control accepted')
    altered = copy.deepcopy(second)
    altered[0]['process'] = first[0]['process']
    try:
        compare(first, altered, spec)
    except ValueError:
        checks.append('reference process reused')
    else:
        raise ValueError('waiter process negative control accepted')
    require(tuple(checks) == CONTROLS, 'waiter negative-control list differs')
    return checks


def normalize(record, input_path):
    input_bytes = input_path.read_bytes()
    spec = json.loads(input_bytes)
    require(spec == EXPECTED_INPUT, 'waiter pinned input changed')
    build = json.loads((record / 'provenance.json').read_bytes())
    provenance(build, record=record)
    first, second = [read_capture(record / f'reference-{capture}.jsonl')
                     for capture in ('a', 'b')]
    observation = compare(first, second, spec)
    controls = reject_controls(first, second, spec, build)
    return {'case': spec['case'], 'input_sha256': hashlib.sha256(input_bytes).hexdigest(),
            'provenance': build, 'processes': [first[0]['process'], second[0]['process']],
            'process_headers': [first[0], second[0]],
            'comparison': observation, 'controls_rejected': controls}


def validate_reference(report, input_path=INPUT):
    spec = json.loads(input_path.read_bytes())
    require(spec == EXPECTED_INPUT and report['case'] == spec['case']
            and report['input_sha256'] == sha(input_path)
            and len(report['processes']) == 2
            and len(set(report['processes'])) == 2
            and len(report['process_headers']) == 2
            and report['processes'] == [header['process']
                                        for header in report['process_headers']]
            and report['controls_rejected'] == list(CONTROLS),
            'waiter normalized report identity differs')
    provenance(report['provenance'])
    for header in report['process_headers']:
        header_matches(header, spec)
    observation = report['comparison']
    require(observation['bounded_shared_outcome_observed'] is True
            and observation['direct_waiter_attachment_observed'] is False
            and observation['held'] == {'task_map_count': 1, 'queue_count': 0,
                'client_sockets_without_reply': 3, 'additional_peer_datagrams': False}
            and len(observation['client']) == 3
            and all(value.get('kind') == 'response' and value.get('rcode') == 0
                    and value.get('address') == spec['answer']
                    and value.get('answer_count') == 1
                    and value.get('authority_count') == 0
                    for value in observation['client'])
            and observation['warm'].get('kind') == 'response'
            and observation['warm'].get('rcode') == 0
            and observation['warm'].get('address') == spec['answer']
            and observation['late_peer_datagrams'] == 0
            and observation['tasks_after'] == 0 and observation['queue_after'] == 0
            and observation['cache_entries'] >= 1,
            'waiter bounded original observation differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, nargs='?')
    parser.add_argument('--inputs', type=Path, default=INPUT)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.report:
        validate_reference(json.loads(args.report.read_bytes()), args.inputs)
        print('Reviewed bounded original waiter observation and provenance passed.')
        return
    require(args.run is not None, 'waiter run directory required')
    report = normalize(args.run, args.inputs)
    (args.run / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f"Two original processes agreed: {report['processes']}; "
          f"bounded shared outcome observed: "
          f"{report['comparison']['bounded_shared_outcome_observed']}; "
          f"{len(report['controls_rejected'])} controls rejected")


if __name__ == '__main__':
    main()
