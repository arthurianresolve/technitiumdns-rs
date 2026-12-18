#!/usr/bin/env python3
"""Compare a pinned NS-only refresh with a previously usable stale A."""

import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import subprocess
import sys

from compare_policy_lists import read_capture, require


ROOT = Path(__file__).resolve().parents[2]
CONTROLS = [
    'client referral outcome changed',
    'stale A retained after referral',
    'referral peer query removed',
    'referral NS target changed',
    'first reply delayed beyond stale wait',
    'quiet peer request introduced',
    'loaded assembly digest changed',
    'process identity reused',
]
SOURCES = [
    'tools/reference/capture_resolver_reply.sh',
    'tools/reference/ResolverReply/ResolverReply.csproj',
    'tools/reference/ResolverReply/Program.cs',
    'tools/reference/ResolverReply/ResolverStaleReferral.cs',
    'tools/reference/compare_resolver_stale_referral.py',
    'evidence/s05/resolver-stale-referral-inputs.json',
]
# The report omitted source_commit; all six hashes match its introduction commit.
REFERENCE_SOURCE_COMMIT = '2cde53f98617668368daf5fca4830a7f46642b87'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_provenance(run):
    recorded = json.loads((run / 'source-provenance.json').read_bytes())
    current = {source: sha(ROOT / source) for source in SOURCES}
    require(recorded == {'source_sha256': current,
                         'runner_sha256': sha(run / 'bin/ResolverReply.dll')},
            'stale referral capture source or runner changed')
    return recorded


def expected_assemblies():
    manifest = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_bytes())
    core = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_bytes())
    digests = manifest['build_sha256']
    names = {'DnsServerCore', 'TechnitiumLibrary.Net', 'DnsServerCore.ApplicationCommon'}
    rows = [item for item in core['provenance']['assemblies']
            if item['identity'].split(', ', 1)[0] in names]
    by_name = {item['identity'].split(', ', 1)[0]: item['sha256'] for item in rows}
    require(len(rows) == 3
            and by_name['DnsServerCore'] == digests['DnsServerCore']
            and by_name['TechnitiumLibrary.Net'] == digests['TechnitiumLibrary.Net'],
            'stale referral pinned assembly manifests disagree')
    return rows


def validate_inputs(inputs):
    require(inputs == {
        'case': 'S05-STALE-002',
        'scenario': 'referral_during_stale_refresh',
        'name': 'referral.lab.example.com',
        'zone': 'lab.example.com',
        'name_server': 'ns.lab.example.com',
        'old_address': '192.0.2.1',
        'prime_ttl': 1,
        'referral_ttl': 20,
        'stale_answer_ttl': 30,
        'expiry_reset_ttl': 10,
        'stale_window': 20,
        'refresh_wait_ms': 600,
        'client_timeout_ms': 2500,
        'forwarder_timeout_ms': 1000,
        'post_first_window_ms': 1500,
        'quiet_window_ms': 50,
        'udp_limit': 1232,
        'first_id': 19700,
    }, 'stale referral input identity changed')


def name_wire(name):
    return b''.join(bytes([len(part)]) + part.encode('ascii') for part in name.split('.')) + b'\0'


def wire_packets(inputs):
    owner = name_wire(inputs['name'])
    zone = name_wire(inputs['zone'])
    position = owner.find(zone)
    require(position == 9, 'referral zone does not begin after the single owner label')
    zone_ptr = struct.pack('!H', 0xC000 | (12 + position))
    question = owner + struct.pack('!HH', 1, 1)
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, 0)
    address = ipaddress.IPv4Address(inputs['old_address']).packed
    a = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, inputs['prime_ttl'], 4) + address
    ns = bytes([2]) + b'ns' + zone_ptr
    referral = zone_ptr + struct.pack('!HHIH', 2, 1, inputs['referral_ttl'], len(ns)) + ns

    def message(identifier, flags, answers=0, authority=0, records=b''):
        return (struct.pack('!6H', identifier, flags, 1, answers, authority, 1)
                + question + records + opt)

    return {
        'query': lambda ident: message(ident, 0x0100),
        'prime': lambda ident: message(ident, 0x8180, answers=1, records=a),
        'referral': lambda ident: message(ident, 0x8180, authority=1, records=referral),
        'empty': lambda ident: message(ident, 0x8180),
    }


def cache_state(inputs, *, stale=False):
    return {'rcode': 0, 'records': [{
        'type': 1,
        'ttl': inputs['stale_answer_ttl'] if stale else inputs['prime_ttl'],
        'original_ttl': inputs['prime_ttl'],
        'stale': stale,
        'expiry_reset': False,
        'data': inputs['old_address'],
        'proof': 'Disabled',
    }], 'ede': [{'code': 3, 'text': inputs['name'] + ' A IN'}] if stale else []}


def empty_state():
    return {'rcode': 0, 'records': [], 'ede': []}


def require_wire(exchange, identifier, response, packets, inputs, phase):
    require(set(exchange) == {'query_hex', 'response_hex', 'elapsed_ms'},
            f'{phase} client observation shape differs')
    require(bytes.fromhex(exchange['query_hex']) == packets['query'](identifier)
            and bytes.fromhex(exchange['response_hex']) == packets[response](identifier),
            f'{phase} client wire differs')
    elapsed = exchange['elapsed_ms']
    require(type(elapsed) is int and 0 <= elapsed < inputs['client_timeout_ms'],
            f'{phase} client timing differs')
    if phase in ('first', 'next'):
        require(elapsed < inputs['refresh_wait_ms'], f'{phase} client timing differs')


def validate(header, row, inputs):
    require(type(header['process']) is int and header['process'] > 0
            and header['runtime'] == '10.0.16' and header['culture'] == 'en-US'
            and header['case_id'] == inputs['case']
            and header['scenario'] == inputs['scenario']
            and header['path'] == 'DnsServer UDP/Forwarder/CacheZoneManager',
            'stale referral capture identity differs')
    assemblies = header['assemblies']
    require(assemblies == expected_assemblies(),
            'stale referral loaded assembly digest differs')
    require(set(row) == {'prime', 'fresh', 'expired', 'first', 'after_first',
                         'after_worker', 'next', 'after_next', 'peer',
                         'peer_at_first', 'peer_in_quiet_window'},
            'stale referral observation shape differs')
    packets = wire_packets(inputs)
    first_id = inputs['first_id']
    require_wire(row['prime'], first_id, 'prime', packets, inputs, 'prime')
    require_wire(row['first'], first_id + 1, 'empty', packets, inputs, 'first')
    require_wire(row['next'], first_id + 2, 'empty', packets, inputs, 'next')
    require(row['fresh'] == cache_state(inputs)
            and row['expired'] == cache_state(inputs, stale=True),
            'stale referral prime or expired cache state differs')
    require(row['after_first'] == empty_state(),
            'stale referral after-first cache state differs')
    require(row['after_worker'] == empty_state()
            and row['after_next'] == empty_state(),
            'stale referral retained cache state differs')
    require(type(row['peer_at_first']) is int and row['peer_at_first'] == 2
            and type(row['peer_in_quiet_window']) is int and row['peer_in_quiet_window'] == 0,
            'stale referral quiet window or first-reply peer count differs')
    require(len(row['peer']) == 2, 'stale referral peer count differs')
    for phase, kind, packet in zip(('prime', 'refresh'), ('positive', 'referral'), row['peer'], strict=True):
        source, port = packet['source'].rsplit(':', 1)
        require(set(packet) == {'phase', 'kind', 'source', 'qname', 'qtype',
                                'query_hex', 'response_hex'}
                and packet['phase'] == phase and packet['kind'] == kind
                and packet['qname'] == inputs['name'] and packet['qtype'] == 1
                and source == '127.0.0.1' and port.isdecimal() and 0 < int(port) <= 65535,
                'stale referral peer attribution differs')
        query = bytes.fromhex(packet['query_hex'])
        require(len(query) >= 2, 'stale referral peer query truncated')
        identifier = struct.unpack_from('!H', query)[0]
        require(query == packets['query'](identifier), 'stale referral peer query differs')
        require(bytes.fromhex(packet['response_hex']) == packets['prime' if kind == 'positive' else kind](identifier),
                f'stale referral {kind} peer reply differs')
    return {
        'case_id': inputs['case'], 'scenario': inputs['scenario'],
        'prime': {'id': first_id, 'rcode': 0, 'address': inputs['old_address'],
                  'ttl': inputs['prime_ttl']},
        'expired': cache_state(inputs, stale=True),
        'refresh_peer': {'rcode': 0, 'answer_count': 0, 'authority_ns': inputs['name_server'],
                         'ttl': inputs['referral_ttl']},
        'first': {'id': first_id + 1, 'rcode': 0, 'answer_count': 0,
                  'authority_count': 0, 'before_stale_wait': True},
        'after_first': empty_state(),
        'next': {'id': first_id + 2, 'rcode': 0, 'answer_count': 0,
                 'authority_count': 0, 'before_stale_wait': True},
        'after_next': empty_state(), 'peer_queries': 2,
        'peer_queries_after_first': 0, 'peer_queries_in_quiet_window': 0,
    }


def compare(first, second, inputs, input_bytes, source=None):
    validate_inputs(inputs)
    left, [left_row] = first
    right, [right_row] = second
    require(left['process'] != right['process'], 'stale referral process identity reused')
    left_projection = validate(left, left_row, inputs)
    right_projection = validate(right, right_row, inputs)
    require(left_projection == right_projection,
            'stale referral independent process outcome differs')
    provenance = {key: left[key] for key in ('runtime', 'culture', 'assemblies')}
    require(provenance == {key: right[key] for key in provenance},
            'stale referral process provenance differs')
    if source is not None:
        provenance.update(source)
    return {'provenance': provenance, 'input_sha256': hashlib.sha256(input_bytes).hexdigest(),
            'trial': left_projection, 'controls_rejected': CONTROLS}


def controls(first, second, inputs, input_bytes):
    def mutate(label, reason, change):
        altered = copy.deepcopy(second)
        change(altered)
        try:
            compare(first, altered, inputs, input_bytes)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'stale referral control accepted: {label}')

    def change_first(out):
        wire = bytearray.fromhex(out[1][0]['first']['response_hex'])
        wire[3] = 2
        out[1][0]['first']['response_hex'] = wire.hex()

    mutate(CONTROLS[0], 'first client wire differs', change_first)
    mutate(CONTROLS[1], 'after-first cache state differs',
           lambda out: out[1][0]['after_first']['records'].append(
               copy.deepcopy(out[1][0]['expired']['records'][0])))
    mutate(CONTROLS[2], 'peer count differs', lambda out: out[1][0]['peer'].pop())
    mutate(CONTROLS[3], 'referral peer reply differs',
           lambda out: out[1][0]['peer'][1].update(response_hex=
               out[1][0]['peer'][1]['response_hex'].replace('026e73c015', '026e78c015')))
    mutate(CONTROLS[4], 'first client timing differs',
           lambda out: out[1][0]['first'].update(elapsed_ms=inputs['refresh_wait_ms'] + 1))
    mutate(CONTROLS[5], 'quiet window or first-reply peer count differs',
           lambda out: out[1][0].update(peer_in_quiet_window=1))
    mutate(CONTROLS[6], 'loaded assembly digest differs',
           lambda out: out[0]['assemblies'][0].update(sha256='0' * 64))
    mutate(CONTROLS[7], 'process identity reused',
           lambda out: out[0].update(process=first[0]['process']))


def validate_reference(report, inputs, input_bytes):
    validate_inputs(inputs)
    require(set(report) == {'provenance', 'input_sha256', 'trial', 'controls_rejected'}
            and report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest()
            and report['controls_rejected'] == CONTROLS,
            'stale referral reference identity or controls differ')
    provenance = report['provenance']
    require(subprocess.run(['git', 'merge-base', '--is-ancestor',
                            REFERENCE_SOURCE_COMMIT, 'HEAD'],
                           cwd=ROOT, capture_output=True, check=False).returncode == 0
            and set(provenance['source_sha256']) == set(SOURCES)
            and len(provenance['runner_sha256']) == 64,
            'stale referral reference source provenance differs')
    for source in SOURCES:
        blob = subprocess.run(['git', 'show', f'{REFERENCE_SOURCE_COMMIT}:{source}'],
                              cwd=ROOT, capture_output=True, check=False)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() ==
                provenance['source_sha256'][source],
                f'stale referral archived source digest differs: {source}')
    require(provenance['runtime'] == '10.0.16' and provenance['culture'] == 'en-US'
            and provenance['assemblies'] == expected_assemblies(),
            'stale referral reference assembly provenance differs')
    expected = {
        'case_id': inputs['case'], 'scenario': inputs['scenario'],
        'prime': {'id': inputs['first_id'], 'rcode': 0,
                  'address': inputs['old_address'], 'ttl': inputs['prime_ttl']},
        'expired': cache_state(inputs, stale=True),
        'refresh_peer': {'rcode': 0, 'answer_count': 0,
                         'authority_ns': inputs['name_server'], 'ttl': inputs['referral_ttl']},
        'first': {'id': inputs['first_id'] + 1, 'rcode': 0, 'answer_count': 0,
                  'authority_count': 0, 'before_stale_wait': True},
        'after_first': empty_state(),
        'next': {'id': inputs['first_id'] + 2, 'rcode': 0, 'answer_count': 0,
                 'authority_count': 0, 'before_stale_wait': True},
        'after_next': empty_state(), 'peer_queries': 2,
        'peer_queries_after_first': 0, 'peer_queries_in_quiet_window': 0,
    }
    require(report['trial'] == expected, 'stale referral submitted trial differs')


if __name__ == '__main__':
    run = Path(sys.argv[1])
    input_bytes = Path(sys.argv[2]).read_bytes()
    inputs = json.loads(input_bytes)
    first, second = [read_capture(run / f'reference-{capture}.jsonl') for capture in ('a', 'b')]
    result = compare(first, second, inputs, input_bytes, source_provenance(run))
    controls(first, second, inputs, input_bytes)
    output = run / 'comparison.json'
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(output)
