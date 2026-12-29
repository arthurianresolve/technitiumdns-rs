#!/usr/bin/env python3
"""Verify submitted Q045 two-interface UDP observations and optional raw captures."""

import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REPORT = ROOT / 'evidence/s03/multi-interface-udp/paired-interface-report.json'
CURRENT_REPORT = ROOT / 'evidence/s03/multi-interface-udp/paired-interface-report-current.json'
REQUALIFIED_REPORT = ROOT / 'evidence/s03/multi-interface-udp/paired-interface-report-current-0ffdc971.json'
RAW_NAMES = ('reference-a', 'reference-b', 'rust-a', 'rust-b')
PORT = 54053
NETWORKS = ('192.0.2', '198.51.100')
HISTORICAL_REPORT_SHA256 = 'dc1918dc30ca1360a89e17e15e7792f6d509f9d82ebd849f7f51c9894e8ffdc8'
HISTORICAL_CANDIDATE_COMMIT = '4d2ce2237dcda3bdd6945cf9199446c1de097505'
HISTORICAL_CANDIDATE_SHA256 = 'b9d0e770839f0d5eb65f449ce8fc78cf0680d46c9effd8af62b6061eef313d62'
CURRENT_CANDIDATE_COMMIT = 'b044931fd6912fa75f27f77ed92fe4e980f9dc65'
CURRENT_CANDIDATE_SHA256 = 'd9537bb8528918195d68447c384214d6f0c22e0d363f3081afa9e627c69ffea5'
REQUALIFIED_CANDIDATE_COMMIT = '0ffdc97148893ce0499b3dc5fa8cf8a618eeeaee'
REQUALIFIED_CANDIDATE_SHA256 = '114de8123f45bfb5f22fd5f2935feb9e7a727cb4715e362beaab3401bf6302a6'
CURRENT_RUST_BUILD = {
    'cargo': 'cargo 1.99.1 (5f94df478 2026-08-27)',
    'command': 'cargo +1.99.1 build --locked --offline --bin tdnsd',
    'environment': {'CARGO_INCREMENTAL': '0', 'CARGO_PROFILE_DEV_DEBUG': '0'},
    'features': ['default'],
    'lockfile_sha256': '91500218b9fb880948ab4d3c598e52346946ca56e207fc694046b3461127fc4a',
    'profile': 'dev; unoptimized; debug information disabled',
    'rustc': 'rustc 1.99.1 (58cf8f9c3 2026-10-13)',
    'target': 'x86_64-unknown-linux-gnu',
}
REQUALIFIED_RUST_BUILD = {
    'cargo': 'cargo 1.99.1 (5f94df478 2026-08-27)',
    'command': 'cargo +1.99.1 build --locked --offline --bin tdnsd',
    'environment': {'CARGO_INCREMENTAL': '0', 'CARGO_PROFILE_DEV_DEBUG': '0'},
    'features': ['default'],
    'lockfile_sha256': '779bcb0d1930b4ca1b4b22a321019c7febaada6fb35b3d797e8ec7f47c47d64a',
    'profile': 'dev; unoptimized; debug information disabled',
    'rustc': 'rustc 1.99.1 (58cf8f9c3 2026-10-13)',
    'target': 'x86_64-unknown-linux-gnu',
}
# Every non-historical capture binds the executable and the complete build together.
PAIRED_BUILDS = {
    'c1ee97d7c64fa59f0283b5e81ceeb27aa713f012': (
        '8deff7aa61f5425a603826b8acd26d1572c84e7f5288d1e7110ea4f0128100cf', REQUALIFIED_RUST_BUILD),
    'a286832d02ca7eb02c30614787ef08220d3d475e': (
        '3225ce8c1b96d15247e4cc11c0b36852ca5405cc3dd21373f8cd3adce990cc69', REQUALIFIED_RUST_BUILD),
    CURRENT_CANDIDATE_COMMIT: (CURRENT_CANDIDATE_SHA256, CURRENT_RUST_BUILD),
    REQUALIFIED_CANDIDATE_COMMIT: (REQUALIFIED_CANDIDATE_SHA256, REQUALIFIED_RUST_BUILD),
    '40e09723fc9ec9ac4d648a8c5588492f22b73955': (
        '22a52cf42a16fee1d446b706eb95aae22ad3d3489ffb9227f5d9504fccc8300e', REQUALIFIED_RUST_BUILD),
}
HISTORICAL_CAPTURE_HARNESS_SHA256 = 'bb550dffebb71d13a2da51ca4a8943ecf5cfcd80331db0f76a46f04f9d09be47'
REFERENCE_HOST_SHA256 = '288647045e707e5f1bdb1123049f41bbbe676431ecfbcd42fe9ae7a6ec4e9faf'
REFERENCE_PROBE_SHA256 = 'bb151b85cdfea803b95a64960d74b37a3c5b41027bca0846e20d1ebd90ed9f98'
REFERENCE_SOURCE_SHA256 = '3443541495e6caa6b58e536df2cd109f4fd7bf6ab7be35458284d339344eff50'
REFERENCE_PROJECT_SHA256 = '90431862a0fa6400d8b93693f223637b1bb625960dbe9eac1bff266696358549'
CURRENT_CAPTURE_HARNESSES_SHA256 = {
    'paired_interface_udp.py': '908b76008a31ba57a01c2abe75b254ed2fec57ad42a34fa646e79feaf77cbe56',
    'multi_interface_udp.py': '064e85fa8369b0d6a096f278d82a3555db262d19c2e2753dca99358bfe05da9e',
}
UDP_COUNTER_SCHEMA_VERSION = 1
UDP_COUNTER_KEYS_V1 = frozenset('''
received connection_accepted dispatched replied global_limit peer_limit stream_limit
malformed proxy_rejected receive_failure source_selection_failure send_failure handshake_failure
frame_timeout request_timeout write_timeout cancelled no_reply invalid_reply accept_backoff
task_failure upstream_connect_failure upstream_source_failure upstream_timeout malformed_dns
http_rejected
'''.split())
REPORT_DIGESTS = {
    'paired-interface-report-current-c1ee97d7.json': '9c53f80dbb6489977ff095971dc2235b2a0a130845e5cdf170d2ba911750869a',
    'paired-interface-report-current-a286832d.json': 'd870911131dceb338dcb9bd431c041c06f5365d988a6245e710b50265a9a8796',
    'paired-interface-report-current-40e09723.json': '7e2887c3c75d60cd833337735146fea512eec2b2d762c3634242f44505efd592',
    DEFAULT_REPORT.name: HISTORICAL_REPORT_SHA256,
    CURRENT_REPORT.name: '4b85b149ba120fbe3f3cb4fae2dc981b936f28ecc5f891f16dbcf2aa22c2a139',
    REQUALIFIED_REPORT.name: 'eb6ea29fa333786ebc79d9c0967e56b6871240b207e81b89107eb9fe5923a307',
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    return sha256(Path(path).read_bytes())


def require_digest(value, label):
    require(isinstance(value, str) and len(value) == 64 and
            all(ch in '0123456789abcdef' for ch in value), f'{label} is not a SHA-256 digest')


def question(family, turn, link):
    identifier = family * 100 + turn * 10 + link
    name = f'q045-{family}-{turn}-{link}.lab.example.com'
    labels = b''.join(bytes((len(part),)) + part.encode('ascii') for part in name.split('.')) + b'\0'
    return struct.pack('!6H', identifier, 0x0100, 1, 0, 0, 0) + labels + struct.pack('!HH', 1, 1)


def answer(query, turn, link):
    address = f'192.0.2.{50 + turn * 2 + link}'
    return (query[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 0) + query[12:] +
            b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + socket_aton(address))


def socket_aton(address):
    return ipaddress.IPv4Address(address).packed


def identity_key(value):
    require({'pid', 'start_ticks', 'namespace'} <= value.keys(), 'process identity is incomplete')
    return value['pid'], value['start_ticks']


def address_source(source):
    require(isinstance(source, list) and len(source) in (2, 4), 'reply source shape differs')
    return {'address': source[0], 'port': source[1],
            'flowinfo': source[2] if len(source) == 4 else 0,
            'scope_id': source[3] if len(source) == 4 else 0}


def same_endpoint(source, destination):
    return (source['address'] == destination[0] and source['port'] == destination[1] and
            source['scope_id'] == (destination[3] if len(destination) == 4 else 0))


def parse_wire(encoded, label):
    try:
        return bytes.fromhex(encoded)
    except (TypeError, ValueError) as error:
        raise ValueError(f'{label} is not hexadecimal wire data') from error


def reference_bind_failures(phase_folder):
    logs = sorted((Path(phase_folder) / 'logs').glob('*.log'))
    require(logs, f'{phase_folder}: C# bind logs are missing')
    content = '\n'.join(path.read_text(errors='strict') for path in logs)
    pattern = (r'^\[[^\]\r\n]+\] \[((?:\[[^\]]+\])|[^\]]+):(\d+)\] '
               r'\[UDP\] DNS Server failed to bind\.$')
    matches = re.findall(pattern, content, re.MULTILINE)
    failures = [line for line in content.splitlines() if '[UDP] DNS Server failed to bind.' in line]
    require(len(matches) == len(failures), f'{phase_folder}: a UDP bind failure log line was not parsed')
    return [f'{address}:{port}' for address, port in matches]


def parse_upstream(encoded, query, actor):
    wire = parse_wire(encoded, 'upstream request')
    require(len(wire) >= 12, 'upstream DNS header is truncated')
    _, _, questions, answers, authorities, additionals = struct.unpack('!6H', wire[:12])
    require(questions == 1 and answers == 0 and authorities == 0,
            'forwarded request has unexpected DNS sections')
    require(wire[12:12 + len(query) - 12] == query[12:],
            'forwarded question differs from the client question')
    if actor == 'reference':
        require(additionals == 1, 'pinned upstream request no longer carries its OPT')
        opt = wire[12 + len(query) - 12:]
        require(opt == b'\x00' + struct.pack('!HHIH', 41, 1232, 0, 0),
                'pinned upstream OPT differs from the recorded 1232-byte offer')
    else:
        require(additionals == 0 and len(wire) == len(query),
                'Rust upstream request unexpectedly changed the client wire')
    return {'additional_records': additionals, 'opt_udp_payload': 1232 if additionals else None}


def validate_capture(path, actor, repetition):
    raw_bytes = Path(path).read_bytes()
    raw = json.loads(raw_bytes)
    require(raw.get('actor') == actor, f'{path}: wrong actor')
    clients = raw.get('clients', [])
    require(len(clients) == 2, f'{path}: expected two clients')
    client_interfaces = [client.get('interface_index') for client in clients]
    require(all(type(index) is int and index > 0 for index in client_interfaces) and
            len(set(client_interfaces)) == 2,
            f'{path}: client interface indices must identify two distinct interfaces')
    require(len({identity_key(client) for client in clients}) == 2,
            f'{path}: client process identities collide')
    require(len({client['namespace'] for client in clients}) == 2,
            f'{path}: client namespaces are shared')
    interfaces = raw.get('interfaces')
    require(isinstance(interfaces, list) and len(interfaces) == 2 and
            all(type(index) is int and index > 0 for index in interfaces) and
            len(set(interfaces)) == 2, f'{path}: server interface indices collide')
    require(raw.get('ephemeral') and len(raw['ephemeral']) == 2,
            f'{path}: ephemeral range is missing')
    ephemeral_low, ephemeral_high = raw['ephemeral']
    server = raw.get('server')
    require(server and server['namespace'] not in {client['namespace'] for client in clients},
            f'{path}: server and client network namespaces overlap')

    identities = [('server', server)] + [(f'client-{i}', client) for i, client in enumerate(clients)]
    observations = []
    phases = raw.get('phases', [])
    require([phase.get('family') for phase in phases] == [4, 6],
            f'{path}: phases must cover IPv4 then IPv6')
    phase_records = []
    for phase in phases:
        family = phase['family']
        daemon = phase.get('daemon')
        require(daemon and daemon['namespace'] == server['namespace'],
                f'{path}: daemon left the isolated server namespace')
        identities.append((f'daemon-v{family}', daemon))
        require(phase.get('exit') == 0 and phase.get('rebound') is True,
                f'{path}: clean shutdown or immediate rebinding failed')
        executable = phase.get('executable')
        require_digest(executable, f'{path}: daemon executable digest')
        if actor == 'reference':
            require(executable == REFERENCE_HOST_SHA256,
                    f'{path}: pinned C# host digest differs')
        if actor == 'rust':
            require(set(phase.get('initial', {})) == UDP_COUNTER_KEYS_V1 and
                    set(phase.get('final', {})) == UDP_COUNTER_KEYS_V1,
                    f'{path}: Rust UDP counter event set differs from version 1')
            if 'counter_schema_version' in phase or 'counter_event_keys' in phase:
                require(phase.get('counter_schema_version') == UDP_COUNTER_SCHEMA_VERSION and
                        phase.get('counter_event_keys') == sorted(UDP_COUNTER_KEYS_V1),
                        f'{path}: Rust UDP counter schema declaration differs')
        require(len(phase.get('turns', [])) == 2, f'{path}: two completion orders are required')
        orders = []
        per_destination = {}
        upstream_shapes = []
        for turn, trial in enumerate(phase['turns']):
            held, fast = turn, 1 - turn
            sent_rows = trial.get('sent', [])
            received_rows = trial.get('received', [])
            require(len(sent_rows) == len(received_rows) == 2,
                    f'{path}: turn does not contain two requests and replies')
            sent_by_link = {row['link']: row for row in sent_rows}
            received_by_link = {row['link']: row for row in received_rows}
            require(set(sent_by_link) == set(received_by_link) == {0, 1},
                    f'{path}: missing or duplicate link result')
            order = [row['link'] for row in received_rows]
            require(order == [fast, held], f'{path}: held/fast completion order changed')
            orders.append(order)
            require(trial.get('held_quiet') is True and trial.get('no_extras') is True,
                    f'{path}: early or extra packet control failed')
            for link in (0, 1):
                sent = sent_by_link[link]
                received = received_by_link[link]
                query = question(family, turn, link)
                require(sent.get('query') == query.hex(), f'{path}: client query differs')
                if family == 4:
                    expected_destination = [f'{NETWORKS[link]}.1', PORT]
                else:
                    expected_destination = ['fe80::53', PORT, 0, clients[link]['interface_index']]
                require(sent.get('destination') == expected_destination,
                        f'{path}: query was not sent on the intended link')
                wire = parse_wire(received.get('reply'), 'client reply')
                expected_wire = answer(query, turn, link)
                require(wire == expected_wire, f'{path}: client reply wire differs from expected bytes')
                source = address_source(received.get('source'))
                if actor == 'rust' or family == 4:
                    require(source == address_source(expected_destination),
                            f'{path}: reply source does not preserve the queried endpoint')
                else:
                    address = ipaddress.IPv6Address(source['address'])
                    require(address.is_link_local and source['scope_id'] == clients[link]['interface_index'],
                            f'{path}: C# fallback reply lost its receiving interface scope')
                    require(isinstance(source['port'], int) and ephemeral_low <= source['port'] <= ephemeral_high,
                            f'{path}: C# fallback port is outside the recorded ephemeral range')
                    require(source['port'] != PORT, f'{path}: C# fallback unexpectedly used the listener port')
                upstream = parse_upstream(sent.get('upstream'), query, actor)
                upstream_shapes.append(upstream)
                destination_key = tuple(sent['destination'])
                per_destination[destination_key] = per_destination.get(destination_key, 0) + 1
                observations.append({
                    'actor': actor,
                    'repetition': repetition,
                    'family': family,
                    'turn': turn,
                    'link': link,
                    'id': int.from_bytes(query[:2], 'big'),
                    'query_sha256': sha256(query),
                    'reply_sha256': sha256(wire),
                    'destination': sent['destination'],
                    'source': source,
                    'upstream': upstream,
                })

        if actor == 'reference':
            logged_failures = reference_bind_failures(Path(path).parent / f'v{family}')
            require(logged_failures == phase.get('failed_binds', []),
                    f'{path}: structured C# bind failures omit or add log records')
            context = phase.get('context', [])
            require(len(context) == 4, f'{path}: C# observer did not record all four contexts')
            context_by_id = {row['id']: row for row in context}
            expected_ids = {family * 100 + turn * 10 + link for turn in (0, 1) for link in (0, 1)}
            require(set(context_by_id) == expected_ids, f'{path}: C# observer IDs differ')
            for turn in (0, 1):
                for link in (0, 1):
                    identifier = family * 100 + turn * 10 + link
                    address = f'{NETWORKS[link]}.1' if family == 4 else 'fe80::53'
                    require(context_by_id[identifier] == {'id': identifier, 'ip': address, 'port': PORT},
                            f'{path}: C# ingress context differs from destination')
            counts = { (row['ip'], row['port']): row['count'] for row in phase.get('counts', []) }
            expected_counts = ({(f'{NETWORKS[0]}.1', PORT): 2, (f'{NETWORKS[1]}.1', PORT): 2}
                               if family == 4 else {('fe80::53', PORT): 4})
            require(counts == expected_counts, f'{path}: C# per-destination controller counts differ')
            failed = phase.get('failed_binds', [])
            require(failed == ([] if family == 4 else ['[fe80::53]:54053'] * 4),
                    f'{path}: C# UDP bind-failure observations differ')
        else:
            initial, final = phase.get('initial', {}), phase.get('final', {})
            require(initial and final, f'{path}: Rust counters are absent')
            require(all(value == 0 for value in initial.values()), f'{path}: Rust counters did not start at zero')
            expected_final = {name: 0 for name in initial}
            for name in ('received', 'dispatched', 'replied'):
                require(name in expected_final, f'{path}: required Rust counter {name} is absent')
                expected_final[name] = 4
            require(final == expected_final, f'{path}: Rust counter deltas differ')

        phase_records.append({
            'family': family,
            'reply_count': 4,
            'completion_orders': orders,
            'destination_request_counts': [
                {'destination': list(destination), 'count': count}
                for destination, count in sorted(per_destination.items())
            ],
            'shutdown_exit': phase['exit'],
            'udp_tcp_rebound': phase['rebound'],
            'failed_udp_binds': phase.get('failed_binds', []),
            'reference_context_count': len(phase.get('context', [])) if actor == 'reference' else None,
            'reference_destination_counts': phase.get('counts') if actor == 'reference' else None,
            'rust_initial_counters': phase.get('initial') if actor == 'rust' else None,
            'rust_final_counters': phase.get('final') if actor == 'rust' else None,
            'upstream_edns_additionals': sorted(row['additional_records'] for row in upstream_shapes),
        })
        if raw.get('capture_inputs') is not None:
            phase_records[-1]['daemon_executable_sha256'] = executable
            if actor == 'rust':
                phase_records[-1]['rust_counter_schema_version'] = phase['counter_schema_version']
                phase_records[-1]['rust_counter_event_keys'] = phase['counter_event_keys']

    require(len({identity_key(value) for _, value in identities}) == len(identities),
            f'{path}: process identities were reused within one capture')
    return {
        'name': f'{actor}-{repetition}',
        'actor': actor,
        'repetition': repetition,
        'raw_sha256': sha256(raw_bytes),
        'server': server,
        'clients': clients,
        'interfaces': raw['interfaces'],
        'ephemeral_port_range': raw['ephemeral'],
        'phases': phase_records,
        'processes': [dict(name=name, **value) for name, value in identities],
    }, observations, raw


def load_manifest():
    manifest_path = ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'
    manifest = json.loads(manifest_path.read_bytes())
    source = manifest['source']
    build = manifest['build_sha256']
    loaded_names = ('DnsServerCore', 'TechnitiumLibrary', 'TechnitiumLibrary.IO',
                    'TechnitiumLibrary.Net', 'TechnitiumLibrary.ByteTree',
                    'TechnitiumLibrary.Security.OTP')
    return {
        'server_commit': source['DnsServer'],
        'library_commit': source['TechnitiumLibrary'],
        'runtime': '10.0.16',
        'assemblies': {name: build[name] for name in loaded_names},
        's00_manifest_sha256': file_sha256(manifest_path),
    }


def build_report(raw_dir, reference_probe=None, candidate_commit=None):
    raw_dir = Path(raw_dir)
    runs, observations, raw_records = [], [], {}
    for name in RAW_NAMES:
        actor, repetition = name.rsplit('-', 1)
        run, rows, raw = validate_capture(raw_dir / name / 'raw.json', actor, repetition)
        runs.append(run)
        observations.extend(rows)
        raw_records[name] = raw
    require(len({record['raw_sha256'] for record in runs}) == 4,
            'capture repetitions must have distinct raw records')
    require(len({identity_key(process) for run in runs for process in run['processes']}) ==
            sum(len(run['processes']) for run in runs), 'process identity reused across capture runs')

    indexed = {(row['actor'], row['repetition'], row['family'], row['turn'], row['link']): row
               for row in observations}
    require(len(indexed) == 32, 'expected exactly 32 client replies')
    pairs = []
    for repetition in ('a', 'b'):
        for family in (4, 6):
            for turn in (0, 1):
                for link in (0, 1):
                    reference = indexed['reference', repetition, family, turn, link]
                    rust = indexed['rust', repetition, family, turn, link]
                    require(reference['query_sha256'] == rust['query_sha256'] and
                            reference['reply_sha256'] == rust['reply_sha256'],
                            'client-facing DNS wire differs between the pinned server and Rust')
                    pairs.append({'repetition': repetition, 'family': family, 'turn': turn,
                                  'link': link, 'wire_sha256': reference['reply_sha256']})

    reference_v4 = [row for row in observations if row['actor'] == 'reference' and row['family'] == 4]
    reference_v6 = [row for row in observations if row['actor'] == 'reference' and row['family'] == 6]
    rust_rows = [row for row in observations if row['actor'] == 'rust']
    exact_v6_address = sum(row['source']['address'] == 'fe80::53' for row in reference_v6)
    rust_binary_hashes = {
        phase['executable']
        for name, raw in raw_records.items() if name.startswith('rust-')
        for phase in raw['phases']
    }
    require(len(rust_binary_hashes) == 1, 'Rust capture binaries differ across phases')
    candidate = {
        'binary_sha256': next(iter(rust_binary_hashes)),
        'commit': candidate_commit or HISTORICAL_CANDIDATE_COMMIT,
    }
    if candidate['commit'] in PAIRED_BUILDS:
        candidate['build'] = PAIRED_BUILDS[candidate['commit']][1]
    reference = load_manifest()
    for name, raw in raw_records.items():
        if raw['actor'] != 'reference':
            continue
        for phase in raw['phases']:
            require(phase.get('runtime') == reference['runtime'],
                    f'{name}: .NET runtime differs from S00 pin')
            require(phase.get('assemblies') == reference['assemblies'],
                    f'{name}: loaded C# assemblies differ from S00 build hashes')
    capture_inputs = [raw.get('capture_inputs') for raw in raw_records.values()]
    has_capture_provenance = all(value is not None for value in capture_inputs)
    require(has_capture_provenance or all(value is None for value in capture_inputs),
            'capture provenance is missing from some actors or repetitions')
    if has_capture_provenance:
        harnesses = [value['harnesses_sha256'] for value in capture_inputs]
        require(all(value == harnesses[0] for value in harnesses),
                'capture harness identities differ across runs')
        require(harnesses[0] == CURRENT_CAPTURE_HARNESSES_SHA256,
                'captured harnesses differ from the pinned current-candidate inputs')
        reference_inputs = [raw_records[name]['capture_inputs']['reference_probe']
                            for name in ('reference-a', 'reference-b')]
        require(reference_inputs[0] is not None and reference_inputs[0] == reference_inputs[1],
                'pinned C# probe identity differs across runs')
        probe = reference_inputs[0]
        expected_probe = {
            'assembly_sha256': REFERENCE_PROBE_SHA256,
            'dotnet_host_sha256': REFERENCE_HOST_SHA256,
            'source_sha256': REFERENCE_SOURCE_SHA256,
            'project_sha256': REFERENCE_PROJECT_SHA256,
        }
        require(probe == expected_probe, 'captured C# probe or host differs from its pinned build inputs')
        require(all(raw_records[name]['capture_inputs']['reference_probe'] is None
                    for name in ('rust-a', 'rust-b')),
                'Rust runs unexpectedly identify a C# probe')
        if reference_probe is not None:
            require(file_sha256(reference_probe) == probe['assembly_sha256'],
                    'specified C# probe differs from the captured binary')
        reference['dotnet_host_sha256'] = probe['dotnet_host_sha256']
        reference['probe_assembly_sha256'] = probe['assembly_sha256']
        capture_provenance = {'harnesses_sha256': harnesses[0], 'reference_probe': probe}
    else:
        reference['dotnet_host_sha256'] = REFERENCE_HOST_SHA256
        reference['probe_assembly_sha256'] = REFERENCE_PROBE_SHA256
        capture_provenance = None
    report = {
        'case': 'S03-UDP-DEST-002',
        'question': 'Q045',
        'status': 'evidence captured; independent review and acceptance remain open',
        'reference': reference,
        'candidate': candidate,
        'raw_artifacts': 'retained outside Git; each local raw.json is bound by the SHA-256 below',
        'runs': runs,
        'reply_observations': sorted(observations, key=lambda row: (row['actor'], row['repetition'], row['family'], row['turn'], row['link'])),
        'dns_wire_pairs': pairs,
        'summary': {
            'capture_repetitions_per_actor': 2,
            'isolated_clients_per_capture': 2,
            'interface_topology': 'two IPv4 /24 links; identical fe80::53/64 addresses on separate IPv6 links',
            'client_replies': 32,
            'dns_wire_equal_pairs': len(pairs),
            'forwarded_client_questions_matched': 32,
            'reference_ipv4_exact_sources': len(reference_v4),
            'reference_ipv6_exact_sources': sum(same_endpoint(row['source'], row['destination']) for row in reference_v6),
            'reference_ipv6_source_address_fe80_53': exact_v6_address,
            'reference_ipv6_alternate_link_local_source_address': len(reference_v6) - exact_v6_address,
            'reference_ipv6_ephemeral_source_ports': sum(row['source']['port'] != PORT for row in reference_v6),
            'rust_exact_sources': sum(same_endpoint(row['source'], row['destination']) for row in rust_rows),
            'rust_scoped_ipv6_exact_sources': sum(row['family'] == 6 and same_endpoint(row['source'], row['destination']) for row in rust_rows),
            'reference_ipv6_udp_bind_failures': sum(
                len(phase['failed_udp_binds']) for run in runs if run['actor'] == 'reference'
                for phase in run['phases'] if phase['family'] == 6),
            'rust_counter_phases': sum(run['actor'] == 'rust' for run in runs) * 2,
            'shutdown_and_rebind_phases': sum(len(run['phases']) for run in runs),
            'reference_upstream_opt_payload_size': 1232,
            'rust_upstream_opt_present': False,
            'wire_comparison_scope': 'client-facing DNS response bytes; upstream requests differ because the pinned server adds an EDNS OPT record',
        },
    }
    if capture_provenance is not None:
        report['capture_provenance'] = capture_provenance
    else:
        report['capture_harness_sha256'] = HISTORICAL_CAPTURE_HARNESS_SHA256
    validate_report(report)
    return report


def validate_report(report):
    require(report.get('case') == 'S03-UDP-DEST-002' and report.get('question') == 'Q045',
            'wrong Q045 case identity')
    require('independent review and acceptance remain open' in report.get('status', ''),
            'report must leave review and acceptance open')
    expected_reference = load_manifest()
    expected_reference.update({
        'dotnet_host_sha256': REFERENCE_HOST_SHA256,
        'probe_assembly_sha256': REFERENCE_PROBE_SHA256,
    })
    require(report.get('reference') == expected_reference, 'pinned C# identities differ from the S00 manifest')
    candidate = report.get('candidate', {})
    require(candidate.get('commit') in {HISTORICAL_CANDIDATE_COMMIT, *PAIRED_BUILDS} and
            isinstance(candidate.get('binary_sha256'), str),
            'Rust candidate identity is not a recorded Q045 candidate')
    is_historical = candidate['commit'] == HISTORICAL_CANDIDATE_COMMIT
    if is_historical:
        require(candidate == {'binary_sha256': HISTORICAL_CANDIDATE_SHA256,
                              'commit': HISTORICAL_CANDIDATE_COMMIT},
                'historical Rust candidate binary differs')
        require(report.get('capture_harness_sha256') == HISTORICAL_CAPTURE_HARNESS_SHA256,
                'historical capture harness digest differs')
        require('capture_provenance' not in report,
                'historical report unexpectedly claims capture provenance')
    else:
        binary_sha256, build = PAIRED_BUILDS[candidate['commit']]
        require(candidate == {'binary_sha256': binary_sha256,
                              'commit': candidate['commit'], 'build': build},
                'current Rust runtime or build identity differs')
        require('capture_harness_sha256' not in report,
                'current report uses an incomplete capture identity')
        provenance = report.get('capture_provenance', {})
        expected_probe = {
            'assembly_sha256': REFERENCE_PROBE_SHA256,
            'dotnet_host_sha256': REFERENCE_HOST_SHA256,
            'source_sha256': REFERENCE_SOURCE_SHA256,
            'project_sha256': REFERENCE_PROJECT_SHA256,
        }
        require(provenance == {'harnesses_sha256': CURRENT_CAPTURE_HARNESSES_SHA256,
                               'reference_probe': expected_probe},
                'current capture inputs are not bound to their source and binaries')
    require(report.get('raw_artifacts') ==
            'retained outside Git; each local raw.json is bound by the SHA-256 below',
            'raw evidence retention statement differs')
    require(len(report.get('runs', [])) == 4, 'report must contain four capture runs')
    names = {run['name'] for run in report['runs']}
    require(names == set(RAW_NAMES), 'report run names differ')
    process_keys = []
    for run in report['runs']:
        actor, repetition = run['name'].rsplit('-', 1)
        require(run.get('actor') == actor and run.get('repetition') == repetition,
                f"{run['name']}: run identity differs")
        require(len(run.get('raw_sha256', '')) == 64 and
                all(ch in '0123456789abcdef' for ch in run['raw_sha256']),
                f"{run['name']}: raw digest is missing or malformed")
        client_interfaces = [client.get('interface_index') for client in run.get('clients', [])]
        require(len(run.get('clients', [])) == 2 and
                len({client['namespace'] for client in run['clients']}) == 2 and
                all(type(index) is int and index > 0 for index in client_interfaces) and
                len(set(client_interfaces)) == 2,
                f"{run['name']}: client network isolation differs")
        interfaces = run.get('interfaces')
        require(isinstance(interfaces, list) and len(interfaces) == 2 and
                all(type(index) is int and index > 0 for index in interfaces) and
                len(set(interfaces)) == 2,
                f"{run['name']}: server interfaces are not two distinct indices")
        require(run['server']['namespace'] not in {client['namespace'] for client in run['clients']},
                f"{run['name']}: server shares a client namespace")
        process_keys.extend(identity_key(process) for process in run.get('processes', []))
        expected_processes = {'server', 'client-0', 'client-1', 'daemon-v4', 'daemon-v6'}
        require({process['name'] for process in run.get('processes', [])} == expected_processes,
                f"{run['name']}: process identity inventory differs")
        for phase in run.get('phases', []):
            daemon = next(p for p in run['processes'] if p['name'] == f"daemon-v{phase['family']}")
            require(daemon['namespace'] == run['server']['namespace'],
                    f"{run['name']}: daemon namespace differs from server")
        require(len(run.get('phases', [])) == 2, f"{run['name']}: phase count differs")
        require([phase['family'] for phase in run['phases']] == [4, 6], f"{run['name']}: phase order differs")
        for phase in run['phases']:
            require(phase['reply_count'] == 4 and phase['completion_orders'] == [[1, 0], [0, 1]],
                    f"{run['name']}: completion-order coverage differs")
            expected_destinations = (
                [{'destination': [f'{NETWORKS[0]}.1', PORT], 'count': 2},
                 {'destination': [f'{NETWORKS[1]}.1', PORT], 'count': 2}]
                if phase['family'] == 4 else
                [{'destination': ['fe80::53', PORT, 0, run['clients'][0]['interface_index']], 'count': 2},
                 {'destination': ['fe80::53', PORT, 0, run['clients'][1]['interface_index']], 'count': 2}]
            )
            require(phase['destination_request_counts'] == expected_destinations,
                    f"{run['name']}: per-interface request counts differ")
            require(phase['shutdown_exit'] == 0 and phase['udp_tcp_rebound'] is True,
                    f"{run['name']}: shutdown/rebind evidence differs")
            require(phase['upstream_edns_additionals'] == ([1] * 4 if run['actor'] == 'reference' else [0] * 4),
                    f"{run['name']}: upstream EDNS summary differs")
            if run['actor'] == 'reference':
                require(phase['reference_context_count'] == 4,
                        f"{run['name']}: C# destination context count differs")
                if not is_historical:
                    require(phase.get('daemon_executable_sha256') == REFERENCE_HOST_SHA256,
                            f"{run['name']}: C# host identity differs")
                expected_failed = [] if phase['family'] == 4 else ['[fe80::53]:54053'] * 4
                require(phase['failed_udp_binds'] == expected_failed,
                        f"{run['name']}: C# bind failure evidence differs")
                expected_counts = ([{'ip': f'{NETWORKS[0]}.1', 'port': PORT, 'count': 2},
                                    {'ip': f'{NETWORKS[1]}.1', 'port': PORT, 'count': 2}]
                                   if phase['family'] == 4 else
                                   [{'ip': 'fe80::53', 'port': PORT, 'count': 4}])
                require(phase['reference_destination_counts'] == expected_counts,
                        f"{run['name']}: C# aggregate destination counters differ")
            else:
                initial = phase.get('rust_initial_counters')
                counters = phase.get('rust_final_counters')
                require(initial and set(initial) == UDP_COUNTER_KEYS_V1 and
                        set(counters or {}) == UDP_COUNTER_KEYS_V1 and
                        all(value == 0 for value in initial.values()),
                        f"{run['name']}: Rust initial counters differ")
                require(counters and counters.keys() == initial.keys() and
                        counters.get('received') == counters.get('dispatched') ==
                        counters.get('replied') == 4 and
                        all(value == 0 for name, value in counters.items()
                            if name not in {'received', 'dispatched', 'replied'}),
                        f"{run['name']}: Rust transport counters differ")
                if not is_historical:
                    require(phase.get('rust_counter_schema_version') == UDP_COUNTER_SCHEMA_VERSION and
                            phase.get('rust_counter_event_keys') == sorted(UDP_COUNTER_KEYS_V1) and
                            phase.get('daemon_executable_sha256') == candidate['binary_sha256'],
                            f"{run['name']}: Rust event schema or executable identity differs")
    require(len(process_keys) == len(set(process_keys)), 'process identity reused across runs')

    observations = report.get('reply_observations', [])
    require(len(observations) == 32, 'report must contain all 32 client replies')
    index = {}
    runs_by_identity = {(run['actor'], run['repetition']): run for run in report['runs']}
    for row in observations:
        key = (row['actor'], row['repetition'], row['family'], row['turn'], row['link'])
        require(row['actor'] in {'reference', 'rust'} and row['repetition'] in {'a', 'b'} and
                row['family'] in {4, 6} and row['turn'] in {0, 1} and row['link'] in {0, 1},
                'reply observation key is outside the experiment matrix')
        require(key not in index, 'duplicate reply observation')
        index[key] = row
        query = question(row['family'], row['turn'], row['link'])
        expected_wire = answer(query, row['turn'], row['link'])
        require(row['id'] == int.from_bytes(query[:2], 'big') and
                row['query_sha256'] == sha256(query) and row['reply_sha256'] == sha256(expected_wire),
                'reported query or expected reply digest differs')
        run = runs_by_identity[row['actor'], row['repetition']]
        expected_destination = ([f'{NETWORKS[row["link"]]}.1', PORT] if row['family'] == 4 else
                                ['fe80::53', PORT, 0, run['clients'][row['link']]['interface_index']])
        require(row['destination'] == expected_destination,
                'reported query destination differs')
        source = row['source']
        if row['actor'] == 'rust' or row['family'] == 4:
            require(same_endpoint(source, row['destination']),
                    'reported exact reply source differs from destination')
        elif row['actor'] == 'reference':
            require(ipaddress.IPv6Address(source['address']).is_link_local and
                    source['scope_id'] == row['destination'][3] and source['flowinfo'] == 0 and
                    run['ephemeral_port_range'][0] <= source['port'] <= run['ephemeral_port_range'][1] and
                    source['port'] != PORT,
                    'reported C# link-local fallback source is not an ephemeral link-local endpoint')
        expected_upstream = ({'additional_records': 1, 'opt_udp_payload': 1232}
                             if row['actor'] == 'reference' else
                             {'additional_records': 0, 'opt_udp_payload': None})
        require(row['upstream'] == expected_upstream,
                'upstream EDNS classification differs')
    require(len(index) == 32, 'reply observation key set is incomplete')

    if is_historical:
        alternate_rows = [row for row in observations
                          if row['actor'] == 'reference' and row['family'] == 6 and
                          row['source']['address'] != 'fe80::53']
        require(len(alternate_rows) == 1 and
                (alternate_rows[0]['repetition'], alternate_rows[0]['turn'],
                 alternate_rows[0]['link']) == ('a', 1, 1) and
                alternate_rows[0]['source'] == {
                    'address': 'fe80::f830:f1ff:fe7e:500d',
                    'flowinfo': 0,
                    'port': 37633,
                    'scope_id': alternate_rows[0]['destination'][3],
                }, 'historical C# alternate reply endpoint differs from the observed row')

    expected_keys = {(actor, repetition, family, turn, link)
                     for actor in ('reference', 'rust') for repetition in ('a', 'b')
                     for family in (4, 6) for turn in (0, 1) for link in (0, 1)}
    require(set(index) == expected_keys, 'reply observations do not cover the full actor/run/family/order matrix')

    pairs = report.get('dns_wire_pairs', [])
    require(len(pairs) == 16, 'report must contain all 16 cross-actor wire pairs')
    pair_keys = set()
    for pair in pairs:
        key = (pair['repetition'], pair['family'], pair['turn'], pair['link'])
        require(key not in pair_keys, 'duplicate DNS wire pair')
        pair_keys.add(key)
        reference = index['reference', *key]
        rust = index['rust', *key]
        require(reference['reply_sha256'] == rust['reply_sha256'] == pair['wire_sha256'],
                'paired client-facing DNS replies do not match')
    require(len(pair_keys) == 16, 'DNS wire pair matrix is incomplete')

    summary = report.get('summary', {})
    reference_v4 = [row for row in observations if row['actor'] == 'reference' and row['family'] == 4]
    reference_v6 = [row for row in observations if row['actor'] == 'reference' and row['family'] == 6]
    rust_rows = [row for row in observations if row['actor'] == 'rust']
    measured = {
        'forwarded_client_questions_matched': len(observations),
        'reference_ipv4_exact_sources': sum(same_endpoint(row['source'], row['destination']) for row in reference_v4),
        'reference_ipv6_exact_sources': sum(same_endpoint(row['source'], row['destination']) for row in reference_v6),
        'reference_ipv6_source_address_fe80_53': sum(row['source']['address'] == 'fe80::53' for row in reference_v6),
        'reference_ipv6_alternate_link_local_source_address': sum(row['source']['address'] != 'fe80::53' for row in reference_v6),
        'reference_ipv6_ephemeral_source_ports': sum(row['source']['port'] != PORT for row in reference_v6),
        'rust_exact_sources': sum(same_endpoint(row['source'], row['destination']) for row in rust_rows),
        'rust_scoped_ipv6_exact_sources': sum(row['family'] == 6 and same_endpoint(row['source'], row['destination']) for row in rust_rows),
        'reference_ipv6_udp_bind_failures': sum(
            len(phase['failed_udp_binds']) for run in report['runs'] if run['actor'] == 'reference'
            for phase in run['phases'] if phase['family'] == 6),
        'rust_counter_phases': sum(run['actor'] == 'rust' for run in report['runs']) * 2,
        'shutdown_and_rebind_phases': sum(len(run['phases']) for run in report['runs']),
    }
    for name, measured_value in measured.items():
        require(summary.get(name) == measured_value, f'Q045 summary {name} does not match detailed observations')
    expected = {
        'capture_repetitions_per_actor': 2,
        'isolated_clients_per_capture': 2,
        'client_replies': 32,
        'dns_wire_equal_pairs': 16,
        'forwarded_client_questions_matched': 32,
        'reference_ipv4_exact_sources': 8,
        'reference_ipv6_exact_sources': 0,
        'reference_ipv6_ephemeral_source_ports': 8,
        'rust_exact_sources': 16,
        'rust_scoped_ipv6_exact_sources': 8,
        'reference_ipv6_udp_bind_failures': 8,
        'rust_counter_phases': 4,
        'shutdown_and_rebind_phases': 8,
        'reference_upstream_opt_payload_size': 1232,
        'rust_upstream_opt_present': False,
    }
    for name, value in expected.items():
        require(summary.get(name) == value, f'Q045 summary {name} differs')
    if is_historical:
        require(summary.get('reference_ipv6_source_address_fe80_53') == 7 and
                summary.get('reference_ipv6_alternate_link_local_source_address') == 1,
                'historical C# source-address split differs')


def verify_raw_against_report(raw_dir, report):
    regenerated = build_report(raw_dir,
                               candidate_commit=report['candidate']['commit'])
    require(regenerated == report, 'submitted report differs from independently checked raw captures')


def load_pinned_report(path):
    path = Path(path)
    expected_digest = REPORT_DIGESTS.get(path.name)
    require(expected_digest is not None, f'{path}: report has no committed digest pin')
    raw_bytes = path.read_bytes()
    require(sha256(raw_bytes) == expected_digest,
            f'{path}: report bytes differ from the committed SHA-256 pin')
    report = json.loads(raw_bytes)
    validate_report(report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path,
                        help='one pinned report; omit to check every committed report')
    parser.add_argument('--raw-dir', type=Path,
                        help='optional local directory with reference-a/b and rust-a/b raw captures')
    parser.add_argument('--write-from-raw', action='store_true',
                        help='write --report from --raw-dir after validating all captures')
    parser.add_argument('--reference-probe', type=Path,
                        help='probe DLL path used when generating a report from raw evidence')
    parser.add_argument('--candidate-commit',
                        help='candidate commit recorded when generating a report from raw evidence')
    args = parser.parse_args(argv)
    if args.write_from_raw:
        require(args.raw_dir is not None and args.report is not None,
                '--write-from-raw requires --raw-dir and --report')
        report = build_report(args.raw_dir, args.reference_probe, args.candidate_commit)
        validate_report(report)
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    else:
        paths = [args.report] if args.report is not None else [
            ROOT / 'evidence/s03/multi-interface-udp' / name for name in REPORT_DIGESTS
        ]
        require(args.raw_dir is None or len(paths) == 1,
                '--raw-dir must be paired with exactly one --report')
        for path in paths:
            report = load_pinned_report(path)
            if args.raw_dir is not None:
                verify_raw_against_report(args.raw_dir, report)
    print('Q045 pinned two-interface reports verified: exact report digests, event schema, topology, source behavior and counters; review remains open.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f'Q045 UDP evidence rejected: {error}', file=sys.stderr)
        raise SystemExit(1)
