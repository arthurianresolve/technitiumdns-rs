#!/usr/bin/env python3
"""Verify two source-bound Rust daemon replays of the reviewed Q043 oracle.

Run with the development-only cryptography 43.0.0 environment. Raw DNS
packets, process logs and synthetic private keys stay in ignored .reference.
Only the normalized reports written to --output-dir are suitable for review.
"""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import subprocess

import cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from compare_policy_lists import require
from compare_resolver_validation_ecs import (
    ecs_fields, expected_inputs, opt, option_rows, question_wire,
    signature_metadata, verify_leaf_signature,
)
from policy_report_wire import record_sections, report_text


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-validation-ecs-inputs.json'
REFERENCE = ROOT / 'evidence/s05/resolver-validation-ecs-reference.json'
REVIEWED_REFERENCE = '32014b967be37791973659dd4c36b63e2c63e232ec2a4d0607cbf76884024ddd'
REVIEWED_PEER = '163ed1d65e2d2b67f3743315921261f59f612ab5d05bbd938b5620aaf1b93b87'
SCENARIOS = ('signed_ecs', 'altered_signature_ecs')
PEER_COUNTS = (1, 1, 2, 2, 10, 10)
PEER_QUESTIONS = (
    ('lab.example.com.', 1), ('lab.example.com.', 1),
    ('lab.example.com.', 1), ('lab.example.com.', 48),
    ('lab.example.com.', 43), ('example.com.', 48),
    ('example.com.', 43), ('com.', 48), ('com.', 43), ('.', 48),
)
SOURCE_FILES = (
    'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/diagnostics.rs',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/reply.rs',
    'crates/tdns-cache/src/ecs_cache.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/main.rs',
    'crates/tdnsd/tests/resolver_ecs_validation.rs',
    'tools/reference/compare_native_validation_ecs.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/compare_resolver_validation_ecs.py',
    'tools/reference/compare_resolver_validation.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-validation-ecs-inputs.json',
    'evidence/s05/resolver-validation-ecs-reference.json',
)
RAW_FILES = (
    'candidate.jsonl', 'candidate-wire.jsonl', 'peer.jsonl', 'process.json',
    'daemon.stdout', 'daemon.stderr', 'peer.stderr', 'resolver.json',
    'root-anchors.xml',
)
CONTROLS = (
    'changed client query', 'changed client AD', 'changed client signature',
    'changed peer leaf signature', 'changed peer ECS scope',
    'removed peer packet', 'reused process', 'changed source commit',
    'changed binary digest', 'changed original digest',
)
CONTROL_REASONS = dict(zip(CONTROLS, (
    'candidate exact client query or wire log differs',
    'candidate client AD, CD or RCODE differs from wire',
    'candidate client RRSIG does not match peer leaf',
    'peer leaf Ed25519 verification differs',
    'candidate peer ECS request or response differs',
    'candidate peer question sequence differs',
    'candidate process identity reused',
    'candidate source commit unavailable',
    'candidate daemon binary digest differs',
    'candidate toolchain, peer or oracle provenance differs',
), strict=True))


def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha(path):
    return sha_bytes(path.read_bytes())


def git(*args):
    return subprocess.check_output(['git', '-C', str(ROOT), *args]).decode().strip()


def lines(path):
    return [json.loads(row) for row in path.read_text().splitlines()]


def read_run(path):
    require(path.is_dir(), 'candidate run directory missing')
    return {
        'directory': path,
        'manifest': json.loads((path / 'run.json').read_text()),
        'trials': {
            scenario: {
                'process': json.loads((path / scenario / 'process.json').read_text()),
                'typed': lines(path / scenario / 'candidate.jsonl'),
                'wire': lines(path / scenario / 'candidate-wire.jsonl'),
                'peer': lines(path / scenario / 'peer.jsonl'),
            }
            for scenario in SCENARIOS
        },
    }


def source_provenance(manifest):
    commit = manifest['source_commit']
    require(len(commit) == 40 and all(c in '0123456789abcdef' for c in commit),
            'candidate source commit invalid')
    known = subprocess.run(['git', '-C', str(ROOT), 'cat-file', '-t', commit],
                           capture_output=True, check=False)
    ancestor = subprocess.run(
        ['git', '-C', str(ROOT), 'merge-base', '--is-ancestor', commit, 'HEAD'],
        capture_output=True, check=False,
    )
    require(known.returncode == 0 and known.stdout.strip() == b'commit'
            and ancestor.returncode == 0, 'candidate source commit unavailable')
    source = {}
    for path in SOURCE_FILES:
        source[path] = sha_bytes(subprocess.check_output(
            ['git', '-C', str(ROOT), 'show', f'{commit}:{path}']))
        require(sha(ROOT / path) == source[path],
                f'candidate source bytes changed since capture: {path}')
    require(source['Cargo.lock'] == manifest['cargo_lock_sha256']
            and source['evidence/s05/resolver-validation-ecs-inputs.json']
                == manifest['input_sha256']
            and source['evidence/s05/resolver-validation-ecs-reference.json']
                == manifest['reference_sha256'],
            'candidate source or frozen oracle digest differs')
    return {
        'commit': commit,
        'crates_tree': git('rev-parse', f'{commit}:crates'),
        'source_sha256': source,
    }


def manifest_provenance(raw, inputs):
    manifest = raw['manifest']
    # Compare exact committed input bytes, not a JSON reserialization.
    require(manifest['case'] == 'S05-ECS-001'
            and manifest['rustc'].startswith('rustc 1.99.1 ')
            and manifest['input_sha256'] == sha(INPUT)
            and manifest['reference_sha256'] == sha(REFERENCE) == REVIEWED_REFERENCE
            and manifest['peer_binary_sha256'] == REVIEWED_PEER
            and type(manifest['test_process']) is int
            and manifest['test_process'] > 0,
            'candidate toolchain, peer or oracle provenance differs')
    namespace = manifest['network_namespace']
    links = namespace['interfaces']
    routes = namespace['routes']
    require(namespace['outer_namespace'] != namespace['inner_namespace']
            and isinstance(links, list) and len(links) == 1
            and links[0]['ifname'] == 'lo'
            and {'LOOPBACK', 'UP'} <= set(links[0]['flags'])
            and set(routes) == {'ipv4', 'ipv6'}
            and all(isinstance(rows, list) for rows in routes.values())
            and all(row.get('dev') == 'lo' and row.get('dst') != 'default'
                    and row.get('gateway') is None
                    for rows in routes.values() for row in rows),
            'candidate network namespace is not loopback-only')
    for kind in ('test', 'daemon', 'peer'):
        path = Path(manifest[f'{kind}_binary'])
        require(path.is_file()
                and sha(path) == manifest[f'{kind}_binary_sha256'],
                f'candidate {kind} binary digest differs')
    source = source_provenance(manifest)
    return {
        'source': source,
        'rustc': manifest['rustc'],
        'test_binary_sha256': manifest['test_binary_sha256'],
        'daemon_binary_sha256': manifest['daemon_binary_sha256'],
        'peer_binary_sha256': manifest['peer_binary_sha256'],
        'input_sha256': manifest['input_sha256'],
        'reference_sha256': manifest['reference_sha256'],
    }


def peer_packets(rows, scenario, inputs):
    require(len(rows) == len(PEER_QUESTIONS)
            and [(r['name'], r['type']) for r in rows] == list(PEER_QUESTIONS),
            'candidate peer question sequence differs')
    key_answers, _, _ = record_sections(bytes.fromhex(rows[3]['response_hex']))
    require(key_answers and key_answers[0].owner == inputs['name']
            and key_answers[0].kind == 48
            and key_answers[0].dns_class == 1
            and key_answers[0].data[:4] == b'\x01\x01\x03\x0f'
            and len(key_answers[0].data) == 36,
            'candidate peer leaf DNSKEY differs')
    public_key = Ed25519PublicKey.from_public_bytes(key_answers[0].data[4:])
    leaf = {'198.51.100.0': [], '198.51.101.0': []}
    normalized = []
    for index, row in enumerate(rows):
        require(row['listener'] == inputs['peer']
                and row['source'] == '127.0.0.22'
                and row['rd'] is row['cd'] is row['do'] is True
                and row['ecs'] is (index < 3),
                'candidate peer source or DNSSEC flags differ')
        request = bytes.fromhex(row['request_hex'])
        response = bytes.fromhex(row['response_hex'])
        require(len(request) >= 12 and len(response) >= 12,
                'candidate peer packet missing')
        q_header = struct.unpack_from('!6H', request)
        r_header = struct.unpack_from('!6H', response)
        question = question_wire(row['name'], row['type'])
        require(q_header[0] == r_header[0]
                and q_header[1:] == ((0x110 if index < 2 else 0x130), 1, 0, 0, 1)
                and r_header[1] == 0x8180 and r_header[2] == 1
                and r_header[4] == 0
                and request[12:12 + len(question)] == question
                and response[12:12 + len(question)] == question,
                'candidate peer request/response ID or question differs')
        q_answers, q_authority, q_extra = record_sections(request)
        answers, authority, extra = record_sections(response)
        require(not q_answers and not q_authority and not authority
                and len(q_extra) == 1 and r_header[3] == len(answers)
                and r_header[5] == len(extra)
                and [record.kind for record in answers] == [row['type'], 46]
                and all(record.dns_class == 1 and record.ttl == 60
                        for record in answers)
                and signature_metadata(answers[1])
                    == {'type_covered': row['type'], 'algorithm': 15},
                'candidate peer packet sections or signature metadata differ')
        options = opt(q_extra[0], udp_size=inputs['udp_limit'], do=True)
        require([code for code, _ in options]
                == ([8] if index < 2 else [5, 8] if index == 2 else [5]),
                'candidate peer request EDNS options differ')
        expected_ecs = None
        if index < 3:
            address = '198.51.101.0' if index == 1 else '198.51.100.0'
            outbound = {'address': address, 'source': 24, 'scope': 0}
            expected_ecs = {'address': address, 'source': 24, 'scope': 24}
            require(ecs_fields(options[-1][1]) == row['ecs_request'] == outbound
                    and len(extra) == 1
                    and [code for code, _ in opt(extra[0], udp_size=512, do=False)]
                        == [15, 8]
                    and ecs_fields(option_rows(extra[0].data)[1][1])
                        == row['ecs_response'] == expected_ecs,
                    'candidate peer ECS request or response differs')
            require(str(ipaddress.IPv4Address(answers[0].data)) == inputs['address'],
                    'candidate peer leaf A address differs')
            verify_leaf_signature(answers[0], answers[1], public_key,
                                  scenario == 'signed_ecs')
            leaf[address].append(answers[1].data)
        else:
            require(not extra
                    and row.get('ecs_request') is None
                    and row.get('ecs_response') is None,
                    'candidate DNSSEC metadata carried ECS')
        normalized.append({
            'name': row['name'], 'type': row['type'],
            'source': row['source'], 'rd': row['rd'],
            'cd': row['cd'], 'do': row['do'],
            'ecs_request': row.get('ecs_request'),
            'ecs_response': expected_ecs,
            'answer_types': [record.kind for record in answers],
        })
    require(len(leaf['198.51.100.0']) == 2
            and len(leaf['198.51.101.0']) == 1,
            'candidate peer leaf observations missing')
    return normalized, leaf, public_key


def client_reply(row, wire_row, original, spec, index, scenario, inputs, leaf, public_key):
    phase = spec['phase']
    require(row['case'] == inputs['case']
            and row['scenario'] == wire_row['scenario'] == scenario
            and row['phase'] == wire_row['phase'] == original['phase'] == phase
            and row['query_hex'] == wire_row['query_hex'] == original['query_hex']
            and row['response_hex'] == wire_row['response_hex'],
            'candidate exact client query or wire log differs')
    query = bytes.fromhex(row['query_hex'])
    response = bytes.fromhex(row['response_hex'])
    ident = inputs['first_id'] + index
    require(struct.unpack_from('!H', query)[0] == ident
            and row['id'] == ident,
            'candidate client query ID differs')
    question = question_wire(inputs['name'])
    require(query[12:12 + len(question)] == question
            and response[12:12 + len(question)] == question,
            'candidate client question differs')
    require(len(response) >= 12, 'candidate client response missing')
    qid, flags, qd, an, ns, ar = struct.unpack_from('!6H', response)
    answers, authority, extra = record_sections(response)
    require(qid == ident and flags & 0x8000 and flags & 0x200 == 0
            and qd == 1 and an == len(answers) and ns == len(authority)
            and ar == len(extra) and not authority
            and len(extra) == 1,
            'candidate client reply header or sections differ')
    require((flags & 0xf) == row['rcode']
            and bool(flags & 0x20) is row['ad']
            and bool(flags & 0x10) is row['cd'] is spec['cd'],
            'candidate client AD, CD or RCODE differs from wire')
    options = opt(extra[0], udp_size=inputs['udp_limit'], do=True)
    require([code for code, _ in options].count(8) == 1
            and all(code in (8, 15) for code, _ in options),
            'candidate client reply ECS/EDE options differ')
    actual_ecs = ecs_fields(next(body for code, body in options if code == 8))
    expected_ecs = {'address': spec['client_ecs']['address'],
                    'source': 32, 'scope': 24}
    require(actual_ecs == row['ecs'] == expected_ecs,
            'candidate client ECS source, address or scope differs')
    _, ede = report_text((), [(extra[0].kind, extra[0].ttl, extra[0].data)])
    require(ede == row['ede'], 'candidate client EDE differs from wire')
    kinds = [record.kind for record in answers]
    addresses = [str(ipaddress.IPv4Address(record.data))
                 for record in answers if record.kind == 1]
    signatures = [signature_metadata(record._replace(ttl=60))
                  for record in answers if record.kind == 46]
    require(kinds == row['answer_types']
            and addresses == row['addresses']
            and [meta['type_covered'] for meta in signatures]
                == row['signature_types']
            and row['do'] is True
            and row['peer_queries'] == PEER_COUNTS[index],
            'candidate client answer or peer count differs from wire')
    failure = scenario == 'altered_signature_ecs' and index >= 4
    require(row['rcode'] == (2 if failure else 0)
            and row['ad'] is (scenario == 'signed_ecs' and index >= 4)
            and kinds == ([] if failure else [1, 46])
            and addresses == ([] if failure else [inputs['address']]),
            'candidate checked or CD validation outcome differs')
    if not failure:
        prefix = '198.51.101.0' if index in (2, 3) else '198.51.100.0'
        sig = answers[1]
        require(all(record.owner == inputs['name']
                    and record.dns_class == 1
                    and 0 < record.ttl <= 60 for record in answers)
                and sig.data in leaf[prefix],
                'candidate client RRSIG does not match peer leaf')
        verify_leaf_signature(answers[0]._replace(ttl=60),
                              sig._replace(ttl=60), public_key,
                              scenario == 'signed_ecs')
    return {
        'phase': phase, 'id': ident, 'rcode': row['rcode'],
        'ad': row['ad'], 'cd': row['cd'], 'do': True,
        'answers': kinds, 'addresses': addresses,
        'signatures': signatures, 'reply_ecs': actual_ecs,
        'ede': ede, 'peer_queries': row['peer_queries'],
        'new_leaf': row['new_leaf'],
        'query_sha256': sha_bytes(query),
        'rrsig_crypto_validity': None if failure else (
            'valid' if scenario == 'signed_ecs' else 'invalid'
        ),
        'rrsig_matches_peer_leaf': None if failure else True,
    }


def trial(raw, scenario, inputs, reference):
    data = raw['trials'][scenario]
    process = data['process']
    manifest = raw['manifest']
    require(set(process) == {'test', 'daemon', 'peer', 'listener'}
            and process['test'] == manifest['test_process']
            and all(type(process[key]) is int and process[key] > 0
                    for key in ('test', 'daemon', 'peer'))
            and len({process['test'], process['daemon'], process['peer']}) == 3
            and process['listener'].startswith('127.0.0.1:'),
            'candidate process identity or listener differs')
    directory = raw['directory'] / scenario
    require(f"DNS listening on {process['listener']}"
            in (directory / 'daemon.stdout').read_text()
            and not (directory / 'daemon.stderr').read_bytes()
            and not (directory / 'peer.stderr').read_bytes(),
            'candidate daemon readiness or stderr differs')
    rows = data['typed']
    wires = data['wire']
    peer = data['peer']
    require(len(rows) == len(wires) == len(inputs['queries']) == 6,
            'candidate client observation count differs')
    normalized_peer, leaf, public_key = peer_packets(peer, scenario, inputs)
    baseline = next(row for row in reference['trials']
                    if row['scenario'] == scenario)
    replies = [
        client_reply(row, wire, original, spec, index, scenario, inputs,
                     leaf, public_key)
        for index, (row, wire, original, spec)
        in enumerate(zip(rows, wires, baseline['replies'],
                         inputs['queries'], strict=True))
    ]
    counts = [row['peer_queries'] for row in replies]
    delta = [count - (counts[i - 1] if i else 0)
             for i, count in enumerate(counts)]
    require(counts == list(PEER_COUNTS)
            and delta == [1, 0, 1, 0, 8, 0]
            and [row['new_leaf'] for row in replies] == [1, 0, 1, 0, 1, 0]
            and len(peer) == counts[-1],
            'candidate peer-work chronology differs')
    expected_validity = (['valid'] * 6 if scenario == 'signed_ecs'
                         else ['invalid'] * 4 + [None] * 2)
    require([row['rrsig_crypto_validity'] for row in replies] == expected_validity
            and [row['rrsig_matches_peer_leaf'] for row in replies]
                == ([True] * 6 if scenario == 'signed_ecs'
                    else [True] * 4 + [None] * 2),
            'candidate client signature validity or peer linkage differs')
    return {
        'scenario': scenario, 'validation': True,
        'replies': replies, 'peer': normalized_peer,
        'peer_delta_per_query': delta,
        'peer_leaf_signature_validity': (
            'valid' if scenario == 'signed_ecs' else 'invalid'
        ),
    }


def normalized_run(raw, inputs, reference):
    provenance = manifest_provenance(raw, inputs)
    trials = [trial(raw, scenario, inputs, reference) for scenario in SCENARIOS]
    path = raw['directory']
    hashes = {
        scenario: {name: sha(path / scenario / name) for name in RAW_FILES}
        for scenario in SCENARIOS
    }
    return {
        'case': 'S05-ECS-001',
        'provenance': provenance,
        'network_namespace': raw['manifest']['network_namespace'],
        'processes': {
            'test': raw['manifest']['test_process'],
            'scenarios': {scenario: raw['trials'][scenario]['process']
                          for scenario in SCENARIOS},
        },
        'raw_log_sha256': {'run.json': sha(path / 'run.json'), 'trials': hashes},
        'direct_daemon_cache_state_observed': False,
        'independent_crypto_library': f'cryptography {cryptography.__version__}',
        'client_rrsig_validity_checked_and_peer_bound': True,
        'trials': trials,
    }


def difference_rows(candidate, reference):
    fields = ('rcode', 'ad', 'cd', 'answers', 'addresses', 'signatures',
              'reply_ecs', 'ede', 'peer_queries')
    rows = []
    for actual, baseline in zip(candidate['trials'], reference['trials'], strict=True):
        require(actual['scenario'] == baseline['scenario'],
                'candidate scenario order differs')
        for reply, original in zip(actual['replies'], baseline['replies'], strict=True):
            require(reply['phase'] == original['phase'],
                    'candidate phase order differs')
            for field in fields:
                if reply[field] != original[field]:
                    rows.append({
                        'scenario': actual['scenario'], 'phase': reply['phase'],
                        'field': field, 'original': original[field],
                        'candidate': reply[field],
                    })
    return rows


def compare(first, second, inputs, reference):
    left = normalized_run(first, inputs, reference)
    right = normalized_run(second, inputs, reference)
    require(left['provenance'] == right['provenance'],
            'candidate runs have different source or binaries')
    ids = []
    for run in (left, right):
        ids.append(run['processes']['test'])
        for scenario in SCENARIOS:
            process = run['processes']['scenarios'][scenario]
            ids.extend([process['daemon'], process['peer']])
    require(len(set(ids)) == len(ids),
            'candidate process identity reused')
    # Sequential unshare processes may receive the same recycled namespace
    # inode after the first exits. Each run separately proves inner != outer
    # and has only a live loopback interface and loopback routes.
    require(len({
        run['raw_log_sha256']['trials'][scenario]['root-anchors.xml']
        for run in (left, right) for scenario in SCENARIOS
    }) == 4, 'candidate synthetic trust anchor reused')
    require(left['trials'] == right['trials'],
            'independent candidate typed observations differ')
    return left, right, {
        'case': 'S05-ECS-001',
        'source_commit': left['provenance']['source']['commit'],
        'reference_sha256': REVIEWED_REFERENCE,
        'input_sha256': sha(INPUT),
        'two_candidate_typed_runs_equal': True,
        'independent_processes': 10,
        'network_namespace_check': (
            'Each run had inner != outer and only an UP loopback interface '
            'with loopback routes; sequential namespace inode values may be recycled.'
        ),
        'synthetic_trust_anchors_distinct': True,
        'client_rrsig_validity_checked_and_peer_bound': True,
        'client_rrsig_validity_by_scenario': {
            'signed_ecs': 'valid in all six client replies',
            'altered_signature_ecs': (
                'invalid in four CD replies; no RRSIG in two checked SERVFAIL replies'
            ),
        },
        'original_differences': difference_rows(left, reference),
        'candidate_cache_state_observed': False,
    }


def rejected(label, first, second, inputs, reference):
    try:
        compare(first, second, inputs, reference)
    except ValueError as error:
        require(CONTROL_REASONS[label] in str(error),
                f'control failed for wrong reason: {label}: {error}')
        return
    raise ValueError(f'negative control accepted: {label}')


def negative_controls(first, second, inputs, reference):
    for label, change in (
        (CONTROLS[0], lambda r: r['trials']['signed_ecs']['typed'][0].__setitem__(
            'query_hex', '00' + r['trials']['signed_ecs']['typed'][0]['query_hex'][2:])),
        (CONTROLS[1], lambda r: r['trials']['signed_ecs']['typed'][0].__setitem__('ad', True)),
        (CONTROLS[5], lambda r: r['trials']['signed_ecs']['peer'].pop()),
        (CONTROLS[7], lambda r: r['manifest'].__setitem__('source_commit', '0' * 40)),
        (CONTROLS[8], lambda r: r['manifest'].__setitem__('daemon_binary_sha256', '0' * 64)),
        (CONTROLS[9], lambda r: r['manifest'].__setitem__('reference_sha256', '0' * 64)),
    ):
        bad = copy.deepcopy(second)
        change(bad)
        rejected(label, first, bad, inputs, reference)
    for label, section, index, field in (
        (CONTROLS[2], 'typed', 0, 'response_hex'),
        (CONTROLS[3], 'peer', 0, 'response_hex'),
        (CONTROLS[4], 'peer', 0, 'response_hex'),
    ):
        bad = copy.deepcopy(second)
        row = bad['trials']['signed_ecs'][section][index]
        packet = bytearray.fromhex(row[field])
        answers, _, extra = record_sections(packet)
        if label == CONTROLS[4]:
            record = extra[0]
            packet[record.offset + 13] ^= 1  # ECS SCOPE PREFIX-LENGTH
        else:
            record = answers[1]
            packet[record.offset + len(record.data) - 1] ^= 1
        row[field] = packet.hex()
        if label == CONTROLS[2]:
            bad['trials']['signed_ecs']['wire'][0]['response_hex'] = row[field]
        rejected(label, first, bad, inputs, reference)
    bad = copy.deepcopy(second)
    bad['manifest']['test_process'] = first['manifest']['test_process']
    for scenario in SCENARIOS:
        bad['trials'][scenario]['process']['test'] = first['manifest']['test_process']
    rejected(CONTROLS[6], first, bad, inputs, reference)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    require(cryptography.__version__ == '43.0.0',
            'Q043 candidate comparator requires cryptography 43.0.0')
    inputs = json.loads(INPUT.read_bytes())
    expected_inputs(inputs)
    reference = json.loads(REFERENCE.read_bytes())
    require(sha(REFERENCE) == REVIEWED_REFERENCE
            and reference['input_sha256'] == sha(INPUT)
            and [row['scenario'] for row in reference['trials']] == list(SCENARIOS),
            'reviewed original Q043 report or input differs')
    first = read_run(args.first)
    second = read_run(args.second)
    left, right, report = compare(first, second, inputs, reference)
    negative_controls(first, second, inputs, reference)
    report['controls_rejected'] = list(CONTROLS)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, result in (
        ('resolver-validation-ecs-native-candidate-a.json', left),
        ('resolver-validation-ecs-native-candidate-b.json', right),
        ('resolver-validation-ecs-native-comparison.json', report),
    ):
        (args.output_dir / name).write_text(json.dumps(result, indent=2) + '\n')
    print(f'Q043 candidate: two typed runs agree; {len(CONTROLS)} controls rejected; '
          f'{len(report["original_differences"])} original differences')


if __name__ == '__main__':
    main()
