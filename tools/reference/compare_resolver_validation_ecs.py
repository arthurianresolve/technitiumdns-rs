#!/usr/bin/env python3
"""Freeze pinned-original validation and ECS observations from two fresh processes.

Use the development-only verifier from an ignored virtual environment::

    python3 -m venv .reference/ecs-crypto-venv
    .reference/ecs-crypto-venv/bin/python -m pip install 'cryptography==43.0.0'
    PATH="$PWD/.reference/ecs-crypto-venv/bin:$PATH" bash tools/reference/capture_resolver_validation.sh --ecs

The Rust workspace and daemon do not depend on this Python package.
"""

import argparse
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import struct
import subprocess

import cryptography
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from compare_policy_lists import read_capture, require
from compare_resolver_validation import same_record
from policy_report_wire import record_sections, report_text


ROOT = Path(__file__).resolve().parents[2]
CONTROLS = (
    'client ECS request changed',
    'client reply AD changed',
    'peer reply ECS scope changed',
    'peer observation removed',
    'hidden warm peer request',
    'loaded assembly digest changed',
    'reused process',
    'peer leaf signature changed',
    'client signature changed',
    'archived source bytes changed',
    'archived runner helper changed',
)
PEER_QUESTIONS = [
    ('lab.example.com.', 1), ('.', 48), ('com.', 43), ('com.', 48),
    ('example.com.', 43), ('example.com.', 48),
    ('lab.example.com.', 43), ('lab.example.com.', 48), ('lab.example.com.', 1),
]
PEER_COUNTS = [8, 8, 9, 9, 9, 9]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def question_wire(name, kind=1):
    labels = [] if name == '.' else name.rstrip('.').split('.')
    return b''.join(bytes([len(label)]) + label.encode('ascii') for label in labels) \
        + b'\0' + struct.pack('!HH', kind, 1)


def option_rows(data):
    rows = []
    offset = 0
    while offset < len(data):
        require(offset + 4 <= len(data), 'truncated EDNS option')
        code, size = struct.unpack_from('!HH', data, offset)
        body = data[offset + 4:offset + 4 + size]
        require(len(body) == size, 'truncated EDNS option value')
        rows.append((code, body))
        offset += 4 + size
    return rows


def ecs_body(address, source, scope):
    ip = ipaddress.IPv4Address(address)
    return struct.pack('!HBB', 1, source, scope) + ip.packed[:(source + 7) // 8]


def ecs_fields(body):
    require(len(body) >= 4, 'truncated ECS option')
    family, source, scope = struct.unpack_from('!HBB', body)
    require(family == 1 and source <= 32 and scope <= 32
            and len(body) == 4 + (source + 7) // 8, 'invalid ECS option length or family')
    padded = body[4:].ljust(4, b'\0')
    require(body == ecs_body(ipaddress.IPv4Address(padded), source, scope), 'noncanonical ECS bits')
    return {'address': str(ipaddress.IPv4Address(padded)), 'source': source, 'scope': scope}


def opt(record, *, udp_size, do):
    require(record.owner == '' and record.kind == 41 and record.dns_class == udp_size
            and record.ttl == (0x8000 if do else 0), 'unexpected OPT header')
    return option_rows(record.data)


def signature_metadata(record):
    require(record.kind == 46 and record.dns_class == 1 and record.ttl == 60
            and len(record.data) >= 18 + 1 + 64, 'invalid synthetic RRSIG record')
    covered, algorithm, labels, original_ttl = struct.unpack_from('!HBBI', record.data)
    expected_labels = 0 if not record.owner else len(record.owner.split('.'))
    require((algorithm, labels, original_ttl) == (15, expected_labels, 60),
            'unexpected RRSIG metadata')
    return {'type_covered': covered, 'algorithm': algorithm}


def signature_parts(record):
    """Return RFC 4034 RRSIG signed prefix and its 64-byte Ed25519 signature."""
    data = record.data
    offset = 18
    labels = []
    while True:
        require(offset < len(data), 'truncated RRSIG signer name')
        length = data[offset]
        offset += 1
        require(length <= 63 and offset + length <= len(data), 'invalid RRSIG signer name')
        if length == 0:
            break
        label = data[offset:offset + length]
        require(label.isascii() and label == label.lower(), 'noncanonical RRSIG signer name')
        labels.append(label.decode('ascii'))
        offset += length
    require('.'.join(labels) == 'lab.example.com' and len(data) - offset == 64,
            'unexpected RRSIG signer or signature length')
    return data[:offset], data[offset:]


def verify_leaf_signature(answer, rrsig, public_key, expected_valid):
    """Verify the captured A RRset using independently parsed packet bytes."""
    signature_metadata(rrsig)
    require(answer.kind == 1 and answer.dns_class == 1 and answer.owner == rrsig.owner
            and len(answer.data) == 4, 'peer leaf RRset differs')
    prefix, signature = signature_parts(rrsig)
    original_ttl = struct.unpack_from('!I', rrsig.data, 4)[0]
    canonical_owner = question_wire(answer.owner)[:-4]
    canonical_rr = canonical_owner + struct.pack(
        '!HHIH', answer.kind, answer.dns_class, original_ttl, len(answer.data)) + answer.data
    try:
        public_key.verify(signature, prefix + canonical_rr)
        valid = True
    except InvalidSignature:
        valid = False
    require(valid is expected_valid, 'peer leaf Ed25519 verification differs')


def git_blob_oid(content):
    return hashlib.sha1(f'blob {len(content)}\0'.encode() + content,
                        usedforsecurity=False).hexdigest()


def verify_archived_source(directory, source, substitute=None):
    """Check every compiled source archive blob, not only recorded Git tree IDs."""
    commit = source['archive_commit']
    overlays = {
        source['overlay']: source['overlay_sha256'],
        'tools/reference/ResolverValidation/Program.cs': source['runner_source_sha256'],
    }
    listed = subprocess.check_output([
        'git', '-C', str(ROOT), 'ls-tree', '-r', '-z', commit, '--',
        'crates', 'tools/resolver-spike', 'tools/reference/ResolverValidation', 'evidence/s05',
    ])
    expected_paths = set()
    overlaid = set()
    for item in listed.split(b'\0'):
        if not item:
            continue
        metadata, raw_path = item.split(b'\t', 1)
        mode, kind, expected_oid = metadata.decode().split()
        name = raw_path.decode()
        expected_paths.add(name)
        path = directory / 'source' / name
        require(kind == 'blob' and (path.is_file() or path.is_symlink()),
                'isolated peer source archive content differs')
        content = os.readlink(path).encode() if mode == '120000' else path.read_bytes()
        if substitute is not None and name == substitute[0]:
            content = substitute[1]
        if name in overlays:
            require(hashlib.sha256(content).hexdigest() == overlays[name],
                    'isolated peer source archive content differs')
            overlaid.add(name)
        else:
            require(git_blob_oid(content) == expected_oid,
                    'isolated peer source archive content differs')
    actual_paths = {
        str(path.relative_to(directory / 'source'))
        for path in (directory / 'source').rglob('*')
        if path.is_file() or path.is_symlink()
    }
    require(expected_paths == actual_paths and overlaid == set(overlays),
            'isolated peer source archive content differs')


def expected_inputs(inputs):
    require(inputs['case'] == 'S05-ECS-001' and inputs['zone'] == ''
            and inputs['name'] == 'lab.example.com' and inputs['address'] == '192.0.2.1'
            and inputs['peer'] == '127.0.0.12:8854' and inputs['udp_limit'] == 1232
            and inputs['max_source'] == 24 and inputs['first_id'] == 15300
            and inputs['observation_ms'] == 50
            and inputs['trials'] == [
                {'scenario': 'signed_ecs', 'validation': True},
                {'scenario': 'altered_signature_ecs', 'validation': True},
            ], 'unexpected validation ECS fixture identity')
    require([(q['phase'], q['cd'], q['client_ecs']) for q in inputs['queries']] == [
        ('cold_cd_left', True, {'address': '198.51.100.77', 'source': 32}),
        ('warm_cd_left', True, {'address': '198.51.100.88', 'source': 32}),
        ('cold_cd_right', True, {'address': '198.51.101.77', 'source': 32}),
        ('warm_cd_right', True, {'address': '198.51.101.88', 'source': 32}),
        ('cold_checked_left', False, {'address': '198.51.100.99', 'source': 32}),
        ('warm_checked_left', False, {'address': '198.51.100.111', 'source': 32}),
    ], 'unexpected validation ECS query schedule')


def provenance(header, folder, inputs):
    pins = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_text())['build_sha256']
    common = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_text())
    application = next(row for row in common['provenance']['assemblies']
                       if row['identity'].startswith('DnsServerCore.ApplicationCommon, '))
    expected = {
        'DnsServerCore': ('15.6.2.0', pins['DnsServerCore']),
        'TechnitiumLibrary.Net': ('15.2.1.0', pins['TechnitiumLibrary.Net']),
        'DnsServerCore.ApplicationCommon': ('10.2.0.0', application['sha256']),
        'BouncyCastle.Cryptography': ('2.0.0.0', inputs['bouncy_castle_sha256']),
    }
    assemblies = header['assemblies']
    require(len(assemblies) == len(expected), 'loaded assembly count differs')
    for row in assemblies:
        name, _, identity_tail = row['identity'].partition(', ')
        require(name in expected and f'Version={expected[name][0]},' in identity_tail
                and row['sha256'] == expected[name][1]
                and sha256(folder / 'bin' / f'{name}.dll') == row['sha256'],
                'loaded assembly identity or digest differs')
    require({row['identity'].split(', ')[0] for row in assemblies} == set(expected)
            and header['culture'] == 'en-US'
            and header['observation_ms'] == inputs['observation_ms'], 'reference provenance drift')
    disk = json.loads((folder / 'provenance.json').read_text())
    signed_packets = [json.loads(line)['response_hex'] for line in (folder / 'peer.jsonl').read_text().splitlines()]
    require(disk == {
        'trust_anchor_sha256': sha256(folder / 'bin/root-anchors.xml'),
        'peer_packets_sha256': sha256(folder / 'peer.jsonl'),
        'runner_sha256': sha256(folder / 'bin/ResolverValidation.dll'),
        'signed_peer_response_sha256': [hashlib.sha256(bytes.fromhex(packet)).hexdigest()
                                        for packet in signed_packets],
    }, 'reference process artifact digest differs')
    return {key: header[key] for key in ('assemblies', 'culture', 'observation_ms')}, disk


def source_provenance(directory):
    source = json.loads((directory / 'source-provenance.json').read_text())
    commit = source['archive_commit']
    overlay = source['overlay']
    def git(*args):
        return subprocess.check_output(['git', '-C', str(ROOT), *args])
    require(len(commit) == 40 and all(c in '0123456789abcdef' for c in commit)
            and overlay == 'tools/resolver-spike/src/validation_trials/reference_peer.rs'
            and source['archive_crates_tree'] == git('rev-parse', f'{commit}:crates').decode().strip()
            and source['archive_probe_tree'] == git('rev-parse', f'{commit}:tools/resolver-spike').decode().strip()
            and source['archive_runner_tree'] == git('rev-parse', f'{commit}:tools/reference/ResolverValidation').decode().strip()
            and source['archive_evidence_tree'] == git('rev-parse', f'{commit}:evidence/s05').decode().strip(),
            'isolated peer source archive provenance differs')
    require(source['archived_overlay_sha256'] == hashlib.sha256(git('show', f'{commit}:{overlay}')).hexdigest()
            and source['overlay_sha256'] == sha256(directory / 'source' / overlay),
            'isolated peer overlay source differs')
    runner = 'tools/reference/ResolverValidation/Program.cs'
    require(source['archived_runner_source_sha256'] == hashlib.sha256(git('show', f'{commit}:{runner}')).hexdigest()
            and source['runner_source_sha256'] == sha256(directory / 'source' / runner),
            'isolated runner overlay source differs')
    paths = {
        'runner_source_sha256': 'tools/reference/ResolverValidation/Program.cs',
        'capture_script_sha256': 'tools/reference/capture_resolver_validation.sh',
        'comparator_sha256': 'tools/reference/compare_resolver_validation_ecs.py',
        'inputs_sha256': 'evidence/s05/resolver-validation-ecs-inputs.json',
    }
    require(all(source[key] == sha256(ROOT / path) for key, path in paths.items()),
            'capture harness source drift')
    helper_paths = (
        'tools/reference/compare_policy_lists.py',
        'tools/reference/compare_resolver_validation.py',
        'tools/reference/policy_report_wire.py',
    )
    reference_paths = (
        'evidence/s00/review-2026-12-15/reproduction.json',
        'evidence/s04/core-wire-reference.json',
    )
    require(source['comparator_imports_sha256'] == {path: sha256(ROOT / path) for path in helper_paths}
            and source['reference_inputs_sha256'] == {path: sha256(ROOT / path) for path in reference_paths},
            'comparator helper or reference input source drift')
    verify_archived_source(directory, source)
    return source


def client_reply(row, query, index, inputs, scenario, peer_signature):
    ident = inputs['first_id'] + index
    address = query['client_ecs']['address']
    require(row['phase'] == query['phase'] and row['id'] == ident and row['cd'] is query['cd'],
            'client phase or identifier differs')
    question = question_wire(inputs['name'])
    client_ecs = ecs_body(address, 32, 0)
    expected_query = (struct.pack('!6H', ident, 0x100 | (0x10 if query['cd'] else 0), 1, 0, 0, 1)
                      + question + struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0x8000, 4 + len(client_ecs))
                      + struct.pack('!HH', 8, len(client_ecs)) + client_ecs)
    require(bytes.fromhex(row['query_hex']) == expected_query, 'client ECS request differs')
    wire = bytes.fromhex(row['response_hex'])
    require(len(wire) >= 12 + len(question), 'truncated client reply')
    wire_id, flags, qd, an, ns, ar = struct.unpack_from('!6H', wire)
    require(wire_id == ident and qd == 1 and wire[12:12 + len(question)] == question
            and flags & 0xFFC0 == 0x8180
            and flags & 0xF == row['rcode']
            and bool(flags & 0x20) is row['ad']
            and bool(flags & 0x10) is row['cd']
            and flags & 0x0200 == 0, 'client reply header observation differs')
    answers, authority, additional = record_sections(wire)
    require(not authority and len(additional) == 1 and an == len(answers) and ns == 0 and ar == 1,
            'client reply section count differs')
    options = opt(additional[0], udp_size=inputs['udp_limit'], do=True)
    require([code for code, _ in options].count(8) == 1
            and all(code in (8, 15) for code, _ in options), 'client reply EDNS options differ')
    ecs = ecs_fields(next(body for code, body in options if code == 8))
    response_source = 24 if index in (0, 2) else 32
    expected_ip = str(ipaddress.IPv4Network(f'{address}/{response_source}', strict=False).network_address)
    require(ecs == {'address': expected_ip, 'source': response_source, 'scope': 24},
            'client reply ECS scope or source differs')
    _, ede = report_text((), [(41, additional[0].ttl, additional[0].data)])
    require(ede == row['ede'], 'client reply EDE observation differs')
    bogus = scenario == 'altered_signature_ecs'
    checked = not query['cd']
    failure = bogus and checked
    expected_ede = ([{'code': 0, 'text': ''}] if index in (0, 2) or bogus else [])
    if bogus:
        expected_ede += [{'code': 6, 'text': 'Attack detected! lab.example.com A IN'}]
    require(ede == expected_ede and row['rcode'] == (2 if failure else 0)
            and row['ad'] is (not bogus) and row['peer_queries'] == PEER_COUNTS[index],
            'validation ECS result or peer count differs')
    require([r.kind for r in answers] == row['answers'] == ([] if failure else [1, 46]),
            'client answer observation differs from wire')
    addresses = []
    signatures = []
    if not failure:
        require(all(r.owner == inputs['name'] and r.dns_class == 1 and r.ttl == 60 for r in answers),
                'client answer owner/class/TTL differs')
        addresses = [str(ipaddress.IPv4Address(answers[0].data))]
        signatures = [signature_metadata(answers[1])]
        require(addresses == [inputs['address']] and signatures == [{'type_covered': 1, 'algorithm': 15}],
                'client signed address differs')
        require(answers[1].data == peer_signature,
                'client signature does not match peer leaf')
    cache = row['cache_lookup']
    expected_cache = {
        'hit': not failure, 'address': None if failure else inputs['address'],
        'ttl': None if failure else 60, 'ecs_source': 32, 'ecs_scope': 24,
        'answer_types': [] if failure else [1, 46],
        'proof': None if failure else ('Bogus' if bogus else 'Secure'),
    }
    require(same_record(cache, expected_cache), 'direct cache validation proof differs')
    return ({key: row[key] for key in ('id', 'phase', 'query_hex', 'rcode', 'ad', 'cd', 'answers', 'ede', 'peer_queries')}
            | {'addresses': addresses, 'signatures': signatures, 'reply_ecs': ecs, 'cache_lookup': cache})


def peer_trace(peer, inputs, scenario):
    require(len(peer) == len(PEER_QUESTIONS), 'peer observation missing or unexpected')
    require([(row['name'], row['type']) for row in peer] == PEER_QUESTIONS,
            'peer question sequence differs')
    normalized = []
    leaf_signatures = {}
    key_answers, _, _ = record_sections(bytes.fromhex(peer[7]['response_hex']))
    dnskey = key_answers[0]
    require(dnskey.owner == 'lab.example.com' and dnskey.kind == 48
            and dnskey.dns_class == 1 and len(dnskey.data) == 36
            and dnskey.data[:4] == b'\x01\x01\x03\x0f',
            'peer Ed25519 DNSKEY differs')
    public_key = Ed25519PublicKey.from_public_bytes(dnskey.data[4:])
    for index, row in enumerate(peer):
        require(row['source'] == '127.0.0.1' and 'listener' not in row
                and row['rd'] is row['cd'] is row['do'] is True
                and row['ecs'] is (index in (0, 8)), 'peer request metadata differs')
        request = bytes.fromhex(row['request_hex'])
        response = bytes.fromhex(row['response_hex'])
        require(len(request) >= 12 and len(response) >= 12, 'peer packet missing')
        request_header = struct.unpack_from('!6H', request)
        reply_header = struct.unpack_from('!6H', response)
        question = question_wire(row['name'], row['type'])
        require(request_header[0] == reply_header[0]
                and request_header[1:] == (0x110, 1, 0, 0, 1)
                and request[12:12 + len(question)] == question
                and reply_header[1] == 0x8180
                and reply_header[2] == 1 and reply_header[4] == 0
                and response[12:12 + len(question)] == question, 'peer packet question or header differs')
        req_answers, req_auth, req_add = record_sections(request)
        answers, authority, additional = record_sections(response)
        require(not req_answers and not req_auth and not authority
                and len(req_add) == 1 and reply_header[3] == len(answers)
                and reply_header[5] == len(additional), 'peer packet sections differ')
        req_options = opt(req_add[0], udp_size=inputs['udp_limit'], do=True)
        require([code for code, _ in req_options] == ([8] if index in (0, 8) else []),
                'peer request ECS option differs')
        require([r.kind for r in answers] == [row['type'], 46]
                and all(r.dns_class == 1 and r.ttl == 60 for r in answers)
                and signature_metadata(answers[1]) == {'type_covered': row['type'], 'algorithm': 15},
                'peer signed response differs')
        if row['type'] == 1:
            require(str(ipaddress.IPv4Address(answers[0].data)) == inputs['address'],
                    'peer leaf address differs')
        expected_ecs = None
        if index in (0, 8):
            prefix = '198.51.100.0' if index == 0 else '198.51.101.0'
            request_ecs = ecs_fields(req_options[0][1])
            expected_request = {'address': prefix, 'source': 24, 'scope': 0}
            expected_ecs = {'address': prefix, 'source': 24, 'scope': 24}
            require(request_ecs == row['ecs_request'] == expected_request,
                    'peer request ECS wire differs')
            require(len(additional) == 1, 'peer leaf reply OPT missing')
            reply_options = opt(additional[0], udp_size=512, do=False)
            require([code for code, _ in reply_options] == [15, 8]
                    and ecs_fields(reply_options[1][1]) == row['ecs_response'] == expected_ecs,
                    'peer reply ECS scope differs')
            _, ede = report_text((), [(41, additional[0].ttl, additional[0].data)])
            require(ede == [{'code': 0, 'text': ''}], 'peer leaf EDE differs')
            verify_leaf_signature(answers[0], answers[1], public_key,
                                  scenario == 'signed_ecs')
            leaf_signatures[prefix] = answers[1].data
        else:
            require(not additional and row.get('ecs_request') is None and row.get('ecs_response') is None,
                    'validation chain carried ECS')
        normalized.append({key: row[key] for key in ('name', 'type', 'source', 'rd', 'cd', 'do', 'ecs')}
                          | {'ecs_request': row.get('ecs_request'), 'ecs_response': expected_ecs,
                             'answer_types': [r.kind for r in answers]})
    require(set(leaf_signatures) == {'198.51.100.0', '198.51.101.0'},
            'peer signed leaf observations missing')
    return normalized, leaf_signatures


def compare(first, second, inputs):
    expected_inputs(inputs)
    source = source_provenance(first[0][0].parent)
    processes = set()
    anchors = set()
    runs = []
    common_provenance = None
    for captures in (first, second):
        trials = []
        for expected, capture in zip(inputs['trials'], captures, strict=True):
            folder, (header, rows), peer = capture
            pid = header['process']
            require(type(pid) is int and pid > 0 and pid not in processes,
                    'capture did not use independent processes')
            processes.add(pid)
            require(header['scenario'] == expected['scenario']
                    and header['validation'] is expected['validation']
                    and len(rows) == len(inputs['queries']), 'validation ECS trial identity or row count differs')
            observed, disk = provenance(header, folder, inputs)
            if common_provenance is None:
                common_provenance = observed
            require(observed == common_provenance, 'loaded assembly provenance drift')
            require(disk['trust_anchor_sha256'] not in anchors, 'synthetic trust anchor reused')
            anchors.add(disk['trust_anchor_sha256'])
            normalized_peer, leaf_signatures = peer_trace(peer, inputs, expected['scenario'])
            replies = [client_reply(
                row, query, index, inputs, expected['scenario'],
                leaf_signatures['198.51.101.0' if index in (2, 3) else '198.51.100.0'],
            ) for index, (row, query) in enumerate(zip(rows, inputs['queries'], strict=True))]
            require(len(peer) == replies[-1]['peer_queries']
                    and replies[0]['peer_queries'] > 0, 'peer positive observer missing')
            trials.append({'scenario': expected['scenario'], 'validation': True,
                           'replies': replies, 'peer': normalized_peer,
                           'peer_delta_per_query': [8, 0, 1, 0, 0, 0]})
        runs.append(trials)
    require(same_record(runs[0], runs[1]), 'independent validation ECS observations differ')
    return {'provenance': common_provenance, 'source': source,
            'independent_crypto_library': f'cryptography {cryptography.__version__}',
            'independent_processes': 4,
            'synthetic_trust_anchors_distinct': True, 'peer_fixture_crypto_verified': True,
            'trials': runs[0]}


def negative_controls(first, second, inputs):
    faults = []
    bad_query = copy.deepcopy(second)
    row = bad_query[0][1][1][0]
    packet = bytearray.fromhex(row['query_hex'])
    packet[-1] ^= 1
    row['query_hex'] = packet.hex()
    faults.append((bad_query, 'client ECS request differs'))
    bad_ad = copy.deepcopy(second)
    row = bad_ad[0][1][1][0]
    packet = bytearray.fromhex(row['response_hex'])
    packet[3] ^= 0x20
    row['response_hex'] = packet.hex()
    faults.append((bad_ad, 'client reply header observation differs'))
    bad_peer = copy.deepcopy(second)
    row = bad_peer[0][2][0]
    packet = bytearray.fromhex(row['response_hex'])
    option = struct.pack('!HH', 8, 7) + ecs_body('198.51.100.0', 24, 24)
    require(packet.count(option) == 1, 'peer control could not locate ECS')
    packet = packet.replace(option, struct.pack('!HH', 8, 7) + ecs_body('198.51.100.0', 24, 16))
    row['response_hex'] = packet.hex()
    faults.append((bad_peer, 'peer reply ECS scope differs'))
    no_observer = copy.deepcopy(second)
    del no_observer[0][2][0]
    faults.append((no_observer, 'peer observation missing'))
    hidden_peer = copy.deepcopy(second)
    hidden_peer[0][1][1][1]['peer_queries'] += 1
    faults.append((hidden_peer, 'validation ECS result or peer count differs'))
    bad_digest = copy.deepcopy(second)
    bad_digest[0][1][0]['assemblies'][0]['sha256'] = '0' * 64
    faults.append((bad_digest, 'loaded assembly identity or digest differs'))
    faults.append((first, 'independent processes'))
    bad_peer_signature = copy.deepcopy(second)
    row = bad_peer_signature[0][2][0]
    packet = bytearray.fromhex(row['response_hex'])
    answers, _, _ = record_sections(packet)
    signature = answers[1]
    packet[signature.offset + len(signature.data) - 1] ^= 1
    row['response_hex'] = packet.hex()
    faults.append((bad_peer_signature, 'peer leaf Ed25519 verification differs'))
    bad_client_signature = copy.deepcopy(second)
    row = bad_client_signature[0][1][1][0]
    packet = bytearray.fromhex(row['response_hex'])
    answers, _, _ = record_sections(packet)
    signature = answers[1]
    packet[signature.offset + len(signature.data) - 1] ^= 1
    row['response_hex'] = packet.hex()
    faults.append((bad_client_signature, 'client signature does not match peer leaf'))
    for label, (fault, reason) in zip(CONTROLS[:-2], faults, strict=True):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(reason in str(error), f'control failed for wrong reason: {label}: {error}')
        else:
            raise ValueError(f'negative control accepted: {label}')
    directory = first[0][0].parent
    source = json.loads((directory / 'source-provenance.json').read_text())
    for label, relative in (
        (CONTROLS[-2], 'crates/tdns-cache/src/lib.rs'),
        (CONTROLS[-1], 'tools/reference/ResolverValidation/ValidationExchange.cs'),
    ):
        contents = (directory / 'source' / relative).read_bytes()
        changed = bytes([contents[0] ^ 1]) + contents[1:]
        try:
            verify_archived_source(directory, source, (relative, changed))
        except ValueError as error:
            require('isolated peer source archive content differs' in str(error),
                    f'control failed for wrong reason: {label}: {error}')
        else:
            raise ValueError(f'negative control accepted: {label}')


def read_trials(directory, inputs):
    runs = []
    for capture in ('a', 'b'):
        trials = []
        for index in range(len(inputs['trials'])):
            folder = directory / f'{capture}-{index}'
            peer = [json.loads(line) for line in (folder / 'peer.jsonl').read_text().splitlines()]
            trials.append((folder, read_capture(folder / 'reference.jsonl'), peer))
        runs.append(trials)
    return runs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    require(cryptography.__version__ == '43.0.0',
            'validation ECS comparator requires cryptography 43.0.0')
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    first, second = read_trials(args.run, inputs)
    result = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-validation-ecs-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"Four independent validation ECS processes agreed; {len(CONTROLS)} negative controls rejected")


if __name__ == '__main__':
    main()
