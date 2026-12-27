"""Verify the pinned original's two-answer lifecycle and its measured Rust differences."""

from collections import Counter
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import struct
import subprocess

from compare_resolver_validation import same_record
from policy_report_wire import record_sections, read_name
from replay_native_ecs_private import parse_ecs_option
from replay_resolver_service import require
from reviewed_evidence import verify_group
from verify_zero_coexistence import CHAIN, expected_reads, repeat_reports, rust_reports, validate as validate_native
from zero_coexist_case import INPUT, ROOT, load_spec, profiles
from zero_coexist_original import runner_overlay, source_paths


FOLDER = ROOT / 'evidence/s05/native-zero-coexistence'


def historical(commit, path):
    return subprocess.check_output(['git', 'show', commit + ':' + str(path)], cwd=ROOT)


def expected_reply(row, spec, index):
    phase, address, ecs, ident = expected_reads(row, spec)[index]
    if phase in ('warm-zero', 'warm-refreshed-zero'):
        address = spec['answers']['refreshed-global' if phase == 'warm-refreshed-zero' and
                                  row['expires'] == 'global' else 'global']
        ecs = None
    elif phase == 'cold-covering' or phase == 'refresh-expired' and row['expires'] == 'covering':
        ecs = dict(address=spec['source_zero'][str(row['family'])], source=0, scope=0)
    validating = row['validating']
    return dict(phase=phase, id=ident, kind='DNSKEY' if index == 0 else 'A', address=address,
                ad=validating, do=validating, signatures=[15] if validating else [],
                independently_verified_signature=validating, ecs=ecs,
                peer_queries=(8 if index == 0 else 10 if index < 7 else 11) if validating else
                             (1 if index == 0 else 3 if index < 7 else 4))


def validate_retained(row, spec):
    network = '0.0.0.0/0' if row['family'] == 4 else '::/0'
    originals = {kind: spec['answers'][kind] for kind in ('global', 'covering')}
    for index, reply in enumerate(row['replies']):
        expected = {} if index == 0 else {row['first']: originals[row['first']]} if index == 1 else dict(originals)
        if index >= 7:
            expected[row['expires']] = spec['answers']['refreshed-' + row['expires']]
        retained = reply['retained']
        require(len(retained) == len(expected), 'original zero-cap retained entry missing')
        entries = {entry['address']: entry for entry in retained}
        require(set(entries) == set(expected.values()), 'original zero-cap retained answer differs')
        for kind, address in expected.items():
            entry = entries[address]
            expired = index == 6 and kind == row['expires']
            require(set(entry) == {'scope', 'address', 'ttl', 'proof', 'expired'} and
                    entry['scope'] == (None if kind == 'global' else network) and
                    entry['proof'] == ('Secure' if row['validating'] else 'Disabled') and
                    entry['expired'] is expired and type(entry['ttl']) is int,
                    'original zero-cap retained scope, proof or expiry differs')
            if expired:
                require(entry['ttl'] == 30, 'original expired-record display TTL differs')
            else:
                ttl = spec['short_ttl'] if kind == row['expires'] and index < 7 else spec['long_ttl']
                require(1 <= entry['ttl'] <= ttl, 'original retained lifetime differs')


def validate_trial(row, spec):
    require(type(row['family']) is int and type(row['validating']) is bool and
            row['fixture_chain_verified'] is True and
            row['authority'] == dict(rcode=0, aa=True, address=spec['authority']['address'], peer_queries=0),
            'original zero-cap fixture or authority control missing')
    require(re.fullmatch(r'net:\[\d+\]', row['namespace']) and
            re.fullmatch(r'net:\[\d+\]', row['outer_namespace']) and
            row['namespace'] != row['outer_namespace'] and row['interfaces'] == ['lo'] and
            re.fullmatch('[a-f0-9]{64}', row['anchor_sha256']) and
            re.fullmatch('[a-f0-9]{64}', row['raw_capture_sha256']), 'original zero-cap isolation or raw binding differs')
    reads = expected_reads(row, spec)
    require(len(row['replies']) == len(reads) == 11, 'original zero-cap phase missing')
    for index, reply in enumerate(row['replies']):
        expected = expected_reply(row, spec, index)
        require(same_record({key: value for key, value in reply.items() if key not in
                             ('ttl', 'retained', 'wire_sha256', 'request_ecs')}, expected),
                'original zero-cap client outcome, echo, flags or peer work differs')
        request = reads[index][2]
        require(reply['request_ecs'] == ([] if request is None else [request]),
                'original zero-cap client input differs from the native schedule')
        require(set(reply['wire_sha256']) == {'query', 'reply'} and
                all(re.fullmatch('[a-f0-9]{64}', value) for value in reply['wire_sha256'].values()),
                'original zero-cap client wire binding missing')
        lifetime = spec['long_ttl']
        if index in (1, 2):
            lifetime = spec['short_ttl'] if expected['phase'] == 'cold-' + row['expires'] else spec['long_ttl']
        elif index in (3, 4, 5):
            lifetime = spec['short_ttl'] if expected['address'] == spec['answers'][row['expires']] else spec['long_ttl']
        require(type(reply['ttl']) is int and 1 <= reply['ttl'] <= lifetime,
                'original zero-cap client TTL outside its lifetime')
        if index in (0, 1, 2, 7):
            require(reply['ttl'] == lifetime, 'original zero-cap cold or refreshed TTL differs')
    network = '0.0.0.0/0' if row['family'] == 4 else '::/0'
    counts = Counter({(spec['leaf'], 'A', None): 2 if row['expires'] == 'global' else 1,
                      (spec['leaf'], 'A', network): 2 if row['expires'] == 'covering' else 1})
    if row['validating']:
        counts.update({(name, kind, None): 1 for name, kind in CHAIN})
        counts[(spec['leaf'], 'DNSKEY', None)] = 2
    else:
        counts[(spec['leaf'], 'DNSKEY', None)] = 1
    require(Counter((q['name'], q['type'], q['ecs']) for q in row['queries']) == counts,
            'original zero-cap peer work or scope differs')
    for query in row['queries']:
        require(query['source'] == '::1' and query['transport'] == ('dot' if row['transport'] == 'dot' else 'h2') and
                query['rd'] is True and query['cd'] is query['do'] is row['validating'],
                'original zero-cap peer source, route or flags differ')
        if query['ecs'] is not None:
            require(query['ecs_wire'] == ('0008000400010000' if row['family'] == 4 else '0008000400020000'),
                    'original zero-cap option bytes differ')
    validate_retained(row, spec)


def validate(record):
    spec, commit = load_spec(), record['source_commit']
    require(type(commit) is str and re.fullmatch('[a-f0-9]{40}', commit) and
            record['schema'] == 1 and record['case'] == spec['case'] and record['schedule'] == spec['schedule'],
            'original zero-cap case identity differs')
    require(set(record['source_sha256']) == set(source_paths(commit)) and
            all(digest == hashlib.sha256(historical(commit, path)).hexdigest()
                for path, digest in record['source_sha256'].items()) and
            record['source_sha256'][INPUT] == hashlib.sha256((ROOT / INPUT).read_bytes()).hexdigest(),
            'original zero-cap source or independent fixture differs')
    overlay = runner_overlay(historical(commit, 'tools/reference/ResolverValidation/Program.cs').decode())
    require(record['runner_overlay_sha256'] == hashlib.sha256(overlay.encode()).hexdigest() and
            re.fullmatch('[a-f0-9]{64}', record['runner_sha256']) and record['sdk'] == '10.0.405' and
            record['tools'] == dict(dnspython='2.9.2', cryptography='51.0.1', h2='4.3.0'),
            'original zero-cap runner, SDK or independent tools differ')
    baseline = json.loads((ROOT / 'evidence/s05/resolver-validation-ecs-reference.json').read_bytes())
    assemblies = {r['identity'].split(', ', 1)[0]: r['sha256'] for r in baseline['provenance']['assemblies']}
    rows = record['results']
    require([(r['transport'], r['family'], r['validating'], r['first'], r['expires'], r['repeat']) for r in rows]
            == list(profiles(spec)), 'original zero-cap profile or repeat missing')
    ids = {row['process'] for row in rows}
    require(len(ids) == len(rows) == 64 and all(type(pid) is int and pid > 0 for pid in ids),
            'original zero-cap process reused')
    for row in rows:
        require(row['loaded_assemblies'] == assemblies, 'original zero-cap loaded assembly digest differs')
        validate_trial(row, spec)
    return ids


def verify_raw_trial(row, folder):
    raw = folder / 'raw.jsonl'
    require(hashlib.sha256(raw.read_bytes()).hexdigest() == row['raw_capture_sha256'],
            'original zero-cap raw capture digest differs')
    values = [json.loads(line) for line in raw.read_text().splitlines()]
    clients = [event for event in values if event['event'] == 'client-exchange']
    snapshots = [event['value'] for event in values if event['event'] == 'cache-snapshot']
    peers = [event for event in values if event['event'] == 'peer-exchange']
    identity, = [event['value'] for event in values if event['event'] == 'identity']
    require(identity['process'] == row['process'] and
            {r['identity'].split(', ', 1)[0]: r['sha256'] for r in identity['assemblies']} == row['loaded_assemblies']
            and len(clients) == len(snapshots) == len(row['replies']) == 11 and
            len(peers) == len(row['queries']), 'original zero-cap raw observation coverage differs')
    for event, snapshot, reply in zip(clients, snapshots, row['replies'], strict=True):
        query, wire = (bytes.fromhex(event[key]) for key in ('query_hex', 'response_hex'))
        require(event['phase'] == reply['phase'] and snapshot == reply['retained'] and
                hashlib.sha256(query).hexdigest() == reply['wire_sha256']['query'] and
                hashlib.sha256(wire).hexdigest() == reply['wire_sha256']['reply'],
                'original zero-cap normalized client or cache observation differs from raw data')
        ident, flags, questions = struct.unpack_from('!HHH', wire)
        name, end = read_name(wire, 12)
        expected_type = 48 if reply['kind'] == 'DNSKEY' else 1
        query_answers, query_authorities, query_extra = record_sections(query)
        require(struct.unpack_from('!6H', query) == (reply['id'], 0x100, 1, 0, 0, 1) and
                not query_answers and not query_authorities and len(query_extra) == 1 and
                query_extra[0].kind == 41 and query_extra[0].dns_class == 1232 and
                query_extra[0].ttl == 0x8000, 'original zero-cap raw client input or DO differs')
        request_ecs = parse_ecs_option(query_extra[0].data)
        if request_ecs is not None:
            request_ecs.pop('family')
        require(reply['request_ecs'] == ([] if request_ecs is None else [request_ecs]),
                'original zero-cap raw client ECS input differs')
        answers, authorities, extra = record_sections(wire)
        require(ident == reply['id'] and flags == (0x81a0 if row['validating'] else 0x8180) and
                questions == 1 and name == 'lab.example.com' and
                wire[12:end + 4] == query[12:end + 4] and wire[end:end + 4] == struct.pack('!HH', expected_type, 1)
                and not authorities and [r.kind for r in answers] ==
                ([expected_type, 46] if row['validating'] else [expected_type]) and
                all(r.owner == name and r.dns_class == 1 and r.ttl == reply['ttl'] for r in answers),
                'original zero-cap raw client header, question or RRsets differ')
        require(len(extra) == 1 and extra[0].kind == 41 and extra[0].dns_class == 1232 and
                extra[0].ttl == (0x8000 if reply['do'] else 0), 'original zero-cap raw response DO differs')
        ecs = parse_ecs_option(extra[0].data)
        if ecs is not None:
            ecs.pop('family')
        require(ecs == reply['ecs'], 'original zero-cap raw response ECS differs')
        if reply['address'] is not None:
            require(str(ipaddress.IPv4Address(answers[0].data)) == reply['address'],
                    'original zero-cap raw client address differs')
        if row['validating']:
            require(struct.unpack_from('!HB', answers[-1].data) == (expected_type, 15),
                    'original zero-cap raw client signature type or algorithm differs')
    for event in peers:
        query, response = (bytes.fromhex(event[key]) for key in ('query_hex', 'response_hex'))
        require(query[:2] == response[:2] and query[2] & 0x80 == 0 and response[2] & 0x80 and
                response[3] & 15 == 0 and event['source'] == '::1',
                'original zero-cap raw peer correlation differs')


def comparison(original, native):
    counts = Counter()
    same_answer_ttl_delta = 0
    different_answer_ttl_deltas = Counter()
    spec = load_spec()
    for reference, candidate in zip(original['results'], native['results'], strict=True):
        fields = ('transport', 'family', 'validating', 'first', 'expires', 'repeat')
        require([reference[key] for key in fields] == [candidate[key] for key in fields],
                'zero-cap comparison profile differs')
        for index, (left, right) in enumerate(zip(reference['replies'], candidate['replies'], strict=True)):
            require(same_record({key: left[key] for key in ('id', 'phase', 'kind', 'ad')},
                                {key: right[key] for key in ('id', 'phase', 'kind', 'ad')}),
                    'zero-cap comparison identity, type or AD differs')
            changed = {key for key in ('address', 'do', 'signatures', 'ecs', 'peer_queries')
                       if not same_record(left[key], right[key])}
            expected = set()
            if left['phase'] in ('warm-zero', 'warm-refreshed-zero'):
                expected.update(('address', 'ecs'))
            if left['phase'] == 'cold-covering' or index == 7 and reference['expires'] == 'covering':
                expected.add('ecs')
            if not reference['validating']:
                expected.update(('do', 'signatures'))
            elif not (index == 1 and reference['first'] == 'global'):
                expected.add('peer_queries')
            require(changed == expected, 'zero-cap comparison has a missing or unexpected difference')
            counts.update(changed)
            delta = abs(left['ttl'] - right['ttl'])
            if left['address'] == right['address']:
                same_answer_ttl_delta = max(same_answer_ttl_delta, delta)
                require(delta <= 1, 'zero-cap same-answer TTLs exceed the age bound')
            else:
                different_answer_ttl_deltas[str(delta)] += 1
        require(reference['authority'] == candidate['authority'], 'zero-cap authority control differs')
    return dict(schema=1, case=spec['case'], schedule=spec['schedule'], profiles=64,
                compared_resolver_replies=704, matched_authority_controls=64,
                matched_fields=['id', 'phase', 'kind', 'ad'],
                differences=dict(sorted(counts.items())), maximum_same_answer_ttl_delta=same_answer_ttl_delta,
                different_answer_ttl_deltas=dict(sorted(different_answer_ttl_deltas.items())),
                original_peer_queries=sum(len(row['queries']) for row in original['results']),
                rust_peer_queries=sum(len(row['queries']) for row in native['results']),
                nonvalidating_peer_do=dict(original=False, rust=True),
                peer_source=dict(original='::1', rust='2001:db8::22'),
                approval='pending independent review')


def verify(folder=FOLDER, raw_root=None, *, require_current=True):
    verify_group(ROOT, [folder / name for name in ('inputs.json', 'original.json', 'comparison.json')],
                 'cd36c866162d82950adf8a7acff6c6fcc863bd2fab05d36db36ab0428ae1d5d3',
                 'pinned original zero-cap lifecycle comparison')
    record = json.loads((folder / 'original.json').read_bytes())
    ids = validate(record)
    if raw_root is not None:
        prefix = 'tools/reference/ResolverValidation/'
        expected = {path.removeprefix(prefix): digest for path, digest in record['source_sha256'].items()
                    if path.startswith(prefix)}
        expected['Program.cs'] = record['runner_overlay_sha256']
        source = raw_root / 'source'
        actual = {path.relative_to(source).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                  for path in source.rglob('*') if path.is_file() and
                  not any(part in ('obj', 'bin') for part in path.relative_to(source).parts)}
        require(actual == expected, 'original zero-cap compiled source copy differs from its manifest')
        for row in record['results']:
            name = f"{row['transport']}-v{row['family']}-{int(row['validating'])}-{row['first']}-{row['expires']}-{row['repeat']}"
            verify_raw_trial(row, raw_root / name)
    rust = rust_reports(folder, require_current=require_current)
    expected = json.loads((folder / 'comparison.json').read_bytes())
    pairs = (rust, repeat_reports(folder)) if require_current else (rust,)
    for pair in pairs:
        native_ids = {row['process'] for report in pair.values() for row in report['results']}
        require(ids.isdisjoint(native_ids), 'original zero-cap reused Rust process identity')
        stock = pair['stock']
        validate_native(stock, 'stock', require_current=require_current)
        require(expected == comparison(record, stock), 'zero-cap original/Rust comparison summary differs')
    return len(ids)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw-root', type=Path)
    args = parser.parse_args()
    print(verify(raw_root=args.raw_root), 'pinned original zero-cap daemons verified; review remains open.')
