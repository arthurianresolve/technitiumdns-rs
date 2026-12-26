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
RAW_NAMES = ('reference-a', 'reference-b', 'rust-a', 'rust-b')
PORT = 54053
NETWORKS = ('192.0.2', '198.51.100')
RUST_SHA256 = 'b9d0e770839f0d5eb65f449ce8fc78cf0680d46c9effd8af62b6061eef313d62'
REFERENCE_HOST_SHA256 = '288647045e707e5f1bdb1123049f41bbbe676431ecfbcd42fe9ae7a6ec4e9faf'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    return sha256(Path(path).read_bytes())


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
    require(len({identity_key(client) for client in clients}) == 2,
            f'{path}: client process identities collide')
    require(len({client['namespace'] for client in clients}) == 2,
            f'{path}: client namespaces are shared')
    require(raw.get('interfaces') and len(raw['interfaces']) == 2 and
            len(set(raw['interfaces'])) == 2, f'{path}: server interface indices collide')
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
        require(phase.get('executable') == (REFERENCE_HOST_SHA256 if actor == 'reference' else RUST_SHA256),
                f'{path}: daemon executable digest differs')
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
    candidate = {
        'binary_sha256': RUST_SHA256,
        'commit': candidate_commit or '4d2ce2237dcda3bdd6945cf9199446c1de097505',
    }
    reference = load_manifest()
    for name, raw in raw_records.items():
        if raw['actor'] != 'reference':
            continue
        for phase in raw['phases']:
            require(phase.get('runtime') == reference['runtime'],
                    f'{name}: .NET runtime differs from S00 pin')
            require(phase.get('assemblies') == reference['assemblies'],
                    f'{name}: loaded C# assemblies differ from S00 build hashes')
    reference['dotnet_host_sha256'] = REFERENCE_HOST_SHA256
    if reference_probe is not None:
        reference['probe_assembly_sha256'] = file_sha256(reference_probe)
    else:
        reference['probe_assembly_sha256'] = 'bb151b85cdfea803b95a64960d74b37a3c5b41027bca0846e20d1ebd90ed9f98'
    report = {
        'case': 'S03-UDP-DEST-002',
        'question': 'Q045',
        'status': 'evidence captured; independent review and acceptance remain open',
        'reference': reference,
        'candidate': candidate,
        'capture_harness_sha256': file_sha256(ROOT / 'tools/transport/paired_interface_udp.py'),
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
        'probe_assembly_sha256': 'bb151b85cdfea803b95a64960d74b37a3c5b41027bca0846e20d1ebd90ed9f98',
    })
    require(report.get('reference') == expected_reference, 'pinned C# identities differ from the S00 manifest')
    require(report.get('candidate') == {
        'binary_sha256': RUST_SHA256,
        'commit': '4d2ce2237dcda3bdd6945cf9199446c1de097505',
    }, 'Rust candidate identity differs')
    require(report.get('capture_harness_sha256') ==
            file_sha256(ROOT / 'tools/transport/paired_interface_udp.py'),
            'capture harness digest differs')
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
        require(len(run.get('clients', [])) == 2 and
                len({client['namespace'] for client in run['clients']}) == 2,
                f"{run['name']}: client network isolation differs")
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
                require(initial and all(value == 0 for value in initial.values()),
                        f"{run['name']}: Rust initial counters differ")
                require(counters and counters.keys() == initial.keys() and
                        counters.get('received') == counters.get('dispatched') ==
                        counters.get('replied') == 4 and
                        all(value == 0 for name, value in counters.items()
                            if name not in {'received', 'dispatched', 'replied'}),
                        f"{run['name']}: Rust transport counters differ")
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
        'reference_ipv6_source_address_fe80_53': 7,
        'reference_ipv6_alternate_link_local_source_address': 1,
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


def verify_raw_against_report(raw_dir, report):
    regenerated = build_report(raw_dir,
                               candidate_commit=report['candidate']['commit'])
    require(regenerated == report, 'submitted report differs from independently checked raw captures')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, default=DEFAULT_REPORT)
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
        require(args.raw_dir is not None, '--write-from-raw requires --raw-dir')
        report = build_report(args.raw_dir, args.reference_probe, args.candidate_commit)
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    report = json.loads(args.report.read_bytes())
    validate_report(report)
    if args.raw_dir is not None and not args.write_from_raw:
        verify_raw_against_report(args.raw_dir, report)
    print('Q045 two-interface UDP report verified: 32 exact client-facing DNS replies, 16 wire pairs, source behavior and counters accounted for; review remains open.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f'Q045 UDP evidence rejected: {error}', file=sys.stderr)
        raise SystemExit(1)
