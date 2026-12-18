#!/usr/bin/env python3
"""Inspect two pinned original negative-admission captures before freezing outcomes."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from compare_policy_lists import read_capture, require
from policy_report_wire import record_sections


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-negative-malformed-inputs.json'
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


def run(record):
    inputs = json.loads(INPUT.read_bytes())
    require(inputs == EXPECTED_INPUT, 'negative-admission frozen input differs')
    build = provenance(record)
    captures = [read_capture(record / f'reference-{suffix}.jsonl') for suffix in 'ab']
    require(captures[0][0]['process'] != captures[1][0]['process'],
            'negative-admission process reused')
    require({key: value for key, value in captures[0][0].items() if key != 'process'}
            == {key: value for key, value in captures[1][0].items() if key != 'process'},
            'negative-admission process provenance differs')
    for header, rows in captures:
        header_matches(header, inputs)
        require(len(rows) == 6, 'negative-admission row count differs')
        for index, row in enumerate(rows):
            scenario = inputs['scenarios'][index // 2]
            wire = bytes.fromhex(row['client_response_hex'])
            require(row['case'] == inputs['case'] and row['scenario'] == scenario['id']
                    and row['phase'] == ('cold' if index % 2 == 0 else 'warm')
                    and row['client_rcode'] == (wire[3] & 15)
                    and row['peer_requests'] == len(row['peer'])
                    and row['late_peer_request'] is False,
                    f'{scenario["id"]}: provisional observation malformed')
            record_sections(wire)
    summary = []
    for index in range(6):
        observed = []
        for _, rows in captures:
            row = rows[index]
            packet = bytes.fromhex(row['client_response_hex'])
            observed.append({'rcode': row['client_rcode'],
                             'answers': struct.unpack_from('!H', packet, 6)[0],
                             'authorities': struct.unpack_from('!H', packet, 8)[0],
                             'peer_requests': row['peer_requests'],
                             'cache_entries': row['cache_entries'],
                             'cache_records': row['cache_records']})
        summary.append({'scenario': inputs['scenarios'][index // 2]['id'],
                        'phase': 'cold' if index % 2 == 0 else 'warm',
                        'observed': observed})
    output = {'status': 'provisional_original_observation',
              'source_commit': build['source_commit'],
              'process_ids': [capture[0]['process'] for capture in captures],
              'summary': summary}
    (record / 'comparison-provisional.json').write_text(json.dumps(output, indent=2) + '\n')
    print(record / 'comparison-provisional.json')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    require(args.inputs == INPUT, 'negative-admission capture input path differs')
    run(args.run)
