"""Verify socket-address ECS eligibility, direct state and independent route controls."""

from collections import Counter
import hashlib
import ipaddress
import json
import re
import struct

from committed_sources import source_digests
from compare_resolver_validation import same_record
from encrypted_zero_denial_case import route_index
from observe_s05_cache import validate_snapshots
from replay_resolver_service import require
from ecs_route_reports import validated_routes
from reviewed_evidence import verify_group
from runtime_qualification import qualify_runtime_source as validate_runtime_source
from short_source_ecs_case import ROOT, INPUT, load_spec, parent_for, profiles, runner_source, source_paths, workload
from verify_checked_ecs_routes import CHAIN, connections, validate_fallback as checked_fallback
from verify_signed_zero_denial import digest, historical
from verify_zero_coexistence import validate_build


FOLDER = ROOT / 'evidence/s05/short-source-routes'
RUST_SHA = {
    '608c18b5': 'd95bcb7fce18577a87fde67266db153d390b8d4bde36dc3ef33af471545ed1fe',
    'd91aae8d': 'c08cb54200b653fef17de3d84a12a705ba2e4082592a87a87697f252164f075f',
    'a7330b6f': '03fcd374c9445c09ee2105b3774d17bbef5e114d2e142d3038b1f8ef591e4103',
    '0ffdc971': '017b4871374826095dbf21c63333d9a7ad82ed781d01466605c36893eb6ae0ed',
    'b142287c': '72b0b3ea9e3a1580968cda015808be4893b53cd322cfcf7fdabce8acc83872f7',
    'ee75756b': 'e318b2f1d2ab0b91a5a4bb152e2841870705a12a3b9820ff0929bf448d62e067',
}
GROUP_SHA = '3738800a0e9aaf111d160db52affc15bbb4455fe078f1f8fa55ea8e13f6d1d02'


def query_wire(spec, step, index, legacy):
    address = ipaddress.ip_address(step['address'])
    name = b''.join(bytes([len(label)]) + label.encode('ascii') for label in spec['name'].rstrip('.').split('.')) + b'\0'
    ecs = struct.pack('!HBB', 1 if address.version == 4 else 2, step['source'], 0)
    ecs += address.packed[:(step['source'] + 7) // 8]
    options = struct.pack('!HH', 8, len(ecs)) + ecs
    return (struct.pack('!HHHHHH', spec['first_id'] + index, 0x100, 1, 0, 0, 1) + name + struct.pack('!HH', 1, 1) +
            b'\0' + struct.pack('!HHIH', 41, spec['udp_limit'], 0 if legacy else 0x8000, len(options)) + options)


def outcomes(row, role, spec):
    narrow, broad = spec['steps'][0]['source'], spec['steps'][1]['source']
    if role == 'original':
        addresses = ['192.0.2.25', '192.0.2.24', '192.0.2.24'] if row['kind'] == 'upper' else ['192.0.2.25', '192.0.2.99']
        scopes = [narrow, broad, broad] if row['kind'] == 'upper' else [narrow, 0]
        counts = ([8, 9, 9] if row['kind'] == 'upper' else [8, 9]) if row['validating'] else (
            [1, 2, 2] if row['kind'] == 'upper' else [1, 2])
    else:
        addresses = ['192.0.2.25', '192.0.2.24', '192.0.2.25'] if row['kind'] == 'upper' else ['192.0.2.25'] * 2
        scopes = [narrow, broad, narrow] if row['kind'] == 'upper' else [narrow] * 2
        counts = ([8, 16, 16] if row['kind'] == 'upper' else [8, 8]) if row['validating'] else (
            [1, 2, 2] if row['kind'] == 'upper' else [1, 1])
    return list(zip(addresses, scopes, counts, strict=True))


def validate_replies(row, spec, role, legacy):
    require(len(row['replies']) == len(spec['steps']), 'short-source client reply missing')
    _, parent = parent_for(load_spec(), row['family'], row['kind'])
    signatures = not legacy and (row['validating'] or role != 'original')
    for index, (reply, step, (address, scope, count)) in enumerate(zip(row['replies'], spec['steps'], outcomes(row, role, spec), strict=True)):
        expected = dict(phase=step['id'], id=spec['first_id'] + index, source=step['client_bind'], rcode=0,
                        ad=row['validating'], cd=False, do=signatures,
                        ecs=dict(address=step['address'], source=step['source'], scope=scope), peer_queries=count,
                        query_sha256=hashlib.sha256(query_wire(spec, step, index, legacy)).hexdigest())
        require(same_record({key: value for key, value in reply.items() if key not in ('answers', 'reply_sha256')}, expected)
                and digest(reply['reply_sha256']), 'short-source answer flags, scope, socket, input or peer work differs')
        if legacy:
            frozen = parent['trial']['rows'][index]
            require(reply['query_sha256'] == hashlib.sha256(bytes.fromhex(frozen['query_hex'])).hexdigest() and
                    reply['reply_sha256'] == hashlib.sha256(bytes.fromhex(frozen['response_hex'])).hexdigest(),
                    'short-source original common query or response bytes differ from parent')
        answers = [dict(name=spec['name'], type='A', address=address)]
        if signatures:
            answers.append(dict(name=spec['name'], type='RRSIG', covered='A', algorithm=15, independently_valid=True))
        require(same_record([{key: value for key, value in answer.items() if key != 'ttl'} for answer in reply['answers']], answers)
                and all(type(answer['ttl']) is int and spec['ttl'] - 5 <= answer['ttl'] <= spec['ttl'] for answer in reply['answers']),
                'short-source selected A, proof visibility, independent signature or TTL differs')


def validate_queries(row, spec, role):
    counts = Counter({(spec['name'], 'A'): 2 if role == 'original' or row['kind'] == 'upper' else 1})
    if row['validating']:
        counts.update({key: (2 if role != 'original' and row['kind'] == 'upper' else 1) for key in CHAIN})
    require(Counter((query['name'], query['type']) for query in row['queries']) == counts,
            'short-source scoped or authenticated-chain peer work differs')
    leaves = [query for query in row['queries'] if query['type'] == 'A']
    expected_steps = spec['steps'][:2 if role == 'original' or row['kind'] == 'upper' else 1]
    require([query['ecs'] for query in leaves] == [dict(address=step['address'], source=step['source'], scope=0)
                                                  for step in expected_steps], 'short-source upstream ECS disclosure differs')
    for query in row['queries']:
        require(query['source'] == '127.0.0.1' and query['rd'] is True and query['cd'] is row['validating'] and
                query['do'] is (row['validating'] or role != 'original') and
                all(digest(query[key]) for key in ('query_sha256', 'reply_sha256')),
                'short-source peer source, validation flags or packet binding differs')
        options = [dict(code=5, data='080a0d0e0f')] if role != 'original' and row['validating'] else []
        if query['type'] == 'A':
            address = ipaddress.ip_address(query['ecs']['address'])
            source = query['ecs']['source']
            data = struct.pack('!HBB', 1 if row['family'] == 4 else 2, source, 0) + address.packed[:(source + 7) // 8]
            options.append(dict(code=8, data=data.hex()))
        else:
            require(query['ecs'] is None, 'short-source trust request disclosed ECS')
        require(same_record(query['options'], options), 'short-source upstream EDNS options differ')


def validate_controls(row, spec, role, position):
    authority = row['authority']
    require(same_record({key: value for key, value in authority.items() if key not in ('query_sha256', 'reply_sha256')},
                        dict(name=spec['authority']['name'], rcode=0, aa=True, ad=False, do=False,
                             address=spec['authority']['address'], ttl=60, peer_queries=0)) and
            all(digest(authority[key]) for key in ('query_sha256', 'reply_sha256')), 'short-source live authority control differs')
    # Only the fallback controls have an extra field. Keep the much larger
    # packet and cache transcripts intact for the read-only shared validator.
    controls = [dict(control) for control in row['route_controls']]
    for control in controls:
        require(control.pop('aa') is False, 'short-source fallback acquired authority status')
    checked_fallback(dict(row, route_controls=controls), role, position, spec)


def validate_cache(row, spec, position):
    rows = row['snapshots']
    validate_snapshots(rows)
    upper = row['kind'] == 'upper'
    expected_events = ['publish', 'publish', 'warm'] if upper else ['publish', 'warm']
    require([snapshot['event'] for snapshot in rows] == expected_events, 'short-source publication or warm selection missing')
    for index, (snapshot, step) in enumerate(zip(rows, spec['steps'], strict=True)):
        networks = {str(ipaddress.ip_network((spec['steps'][0]['address'], spec['steps'][0]['source'])))}
        if upper and index:
            networks.add(str(ipaddress.ip_network((step['address'], step['source']))))
        require(snapshot['pid'] == row['process'] and snapshot['name'] == spec['name'] and
                type(snapshot['route']) is int and snapshot['route'] == route_index(position) and
                snapshot['generation'] == 0 and snapshot['client_source'] == step['source'] and
                snapshot['ecs'] == str(ipaddress.ip_network((step['address'], step['source']))) and
                snapshot['unchecked'] is False and snapshot['need_signatures'] is True and
                snapshot['failure_count'] == snapshot['flight_count'] == 0 and snapshot['request_in_flight'] is False and
                {entry['network'] for entry in snapshot['entries']} == networks and
                snapshot['entry_count'] == len(networks), 'short-source lookup key, route, scope index or work accounting differs')
        for entry in snapshot['entries']:
            network = ipaddress.ip_network(entry['network'])
            require(entry['route'] == route_index(position) and type(entry['route']) is int and entry['generation'] == 0 and
                    entry['name'] == spec['name'] and entry['ecs'] == entry['network'] and
                    entry['client_source'] == network.prefixlen and entry['validating'] is row['validating'] and
                    entry['unchecked'] is entry['retry'] is entry['negative_with_soa'] is False and
                    entry['positive'] is entry['fresh'] is entry['need_signatures'] is entry['signatures_requested'] is True and
                    entry['scope_use'] == 'Covering' and entry['answer_scope'] == f'Some(Reported({network.prefixlen}))' and
                    entry['eligible'] is True and
                    entry['stale_allowed'] is row['validating'] and type(entry['ttl']) is int and 115 <= entry['ttl'] <= 120,
                    'short-source retained object eligibility, source, policy or lifetime differs')
        if snapshot['event'] == 'warm':
            selected, = [entry for entry in snapshot['entries'] if entry['selected']]
            require(selected['network'] == str(ipaddress.ip_network((spec['steps'][0]['address'], spec['steps'][0]['source'])))
                    and selected['client_source'] > snapshot['client_source'],
                    'short-source warm read did not select the live narrower object')


def validate_original_cache(row, spec):
    require(len(row['retained']) == len(spec['steps']), 'short-source original direct-state observation missing')
    narrow = str(ipaddress.ip_network((spec['steps'][0]['address'], spec['steps'][0]['source'])))
    other = (str(ipaddress.ip_network((spec['steps'][1]['address'], spec['steps'][1]['source']))) if row['kind'] == 'upper' else
             '0.0.0.0/0' if row['family'] == 4 else '::/0')
    for index, records in enumerate(row['retained']):
        expected = {(narrow, '192.0.2.25')}
        if index:
            expected.add((other, '192.0.2.24' if row['kind'] == 'upper' else '192.0.2.99'))
        answers = [record for record in records if record['type'] == 'A']
        require({(record['scope'], record['address']) for record in answers} == expected and len(answers) == len(expected) and
                Counter(record['type'] for record in records if record['type'] != 'A') ==
                Counter(['DNSKEY', 'DS'] if row['validating'] else []), 'short-source original scope or trust objects differ')
        for record in records:
            require(record['proof'] == ('Secure' if row['validating'] else 'Disabled') and record['expired'] is record['stale'] is False and
                    record['special'] is record['special_rcode'] is record['soa_ttl'] is record['soa_minimum'] is None and
                    record['original_ttl'] == (120 if record['type'] == 'A' else 60) and type(record['ttl']) is int and
                    record['original_ttl'] - 5 <= record['ttl'] <= record['original_ttl'] and
                    (record['type'] == 'A' or record['scope'] is record['address'] is None),
                    'short-source original proof, lifetime or retained class differs')


def validate_identity(record, role, position, spec, paths, runner, input_path, *, require_current=True):
    commit = record['source_commit']
    require(record['schema'] == 1 and record['case'] == spec['case'] and record['schedule'] == spec['schedule'] and
            record['role'] == role and record['position'] == position and (position != 'legacy' or role == 'original'),
            'short-source capture identity differs')
    require(record['source_sha256'] == source_digests(ROOT, commit, paths(commit)) and
            record['source_sha256'][input_path] == hashlib.sha256((ROOT / input_path).read_bytes()).hexdigest(),
            'short-source captured source or frozen workload differs')
    tools = record['tools']
    require({key: tools[key] for key in ('dnspython', 'cryptography', 'h2')} ==
            dict(dnspython='2.9.2', cryptography='51.0.1', h2='4.3.0') and re.fullmatch(r'3\.13\.\d+', tools['python']) and
            tools['openssl'].startswith('OpenSSL ') and tools['openssl_cli'].startswith('OpenSSL '), 'short-source tool identity differs')
    if role == 'original':
        require(record['sdk'] == '10.0.405' and digest(record['runner_sha256']) and
                record['runner_overlay_sha256'] == hashlib.sha256(runner(historical(
                    commit, 'tools/reference/ResolverValidation/Program.cs').decode(), position).encode()).hexdigest() and
                record['observer_sha256'] == hashlib.sha256(historical(commit, 'tools/reference/signed_zero_denial_original.cs')).hexdigest(),
                'short-source original runner or observer source differs')
        assemblies = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in json.loads(
            (ROOT / 'evidence/s05/resolver-validation-ecs-reference.json').read_bytes())['provenance']['assemblies']}
    else:
        validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
        validate_build(record, role, require_current=require_current)
        assemblies = None
    return assemblies


def validate_row_identity(row, assemblies):
    require(row['fixture_chain_verified'] is True and row['loaded_assemblies'] == assemblies and
            re.fullmatch(r'net:\[\d+\]', row['namespace']) and re.fullmatch(r'net:\[\d+\]', row['outer_namespace']) and
            row['namespace'] != row['outer_namespace'] and row['interfaces'] == ['lo'] and
            digest(row['anchor_sha256']) and digest(row['raw_capture_sha256']) and
            (digest(row['certificate_sha256']) if row['transport'] in ('dot', 'doh') else row['certificate_sha256'] is None),
            'short-source fixture, assembly, namespace or artifact identity differs')
    original = assemblies is not None
    require((type(row['runtime']) is str and re.fullmatch(r'10\.0\.\d+', row['runtime']) and
             row['framework'] == '.NET ' + row['runtime']) if original else row['runtime'] is row['framework'] is None,
            'short-source actual original runtime identity differs')


def validate(record, role, position, *, require_current=True):
    spec = load_spec()
    assemblies = validate_identity(record, role, position, spec, source_paths, runner_source, INPUT, require_current=require_current)
    rows = record['results']
    require([(r['transport'], r['family'], r['validating'], r['kind'], r['repeat']) for r in rows] == list(profiles(spec, position)),
            'short-source profile, validation setting or repeat missing')
    ids = {row['process'] for row in rows}
    require(len(ids) == len(rows) and all(type(pid) is int and pid > 0 for pid in ids), 'short-source process reused')
    require(len({row['anchor_sha256'] for row in rows}) == len(rows), 'short-source generated anchor reused')
    certificates = [row['certificate_sha256'] for row in rows if row['transport'] in ('dot', 'doh')]
    require(len(set(certificates)) == len(certificates), 'short-source generated certificate reused')
    profiles_seen = {(row['family'], row['kind']) for row in rows}
    recipes = {key: workload(spec, *key, position == 'legacy') for key in profiles_seen}
    for row in rows:
        recipe = recipes[row['family'], row['kind']]
        validate_row_identity(row, assemblies)
        validate_replies(row, recipe, role, position == 'legacy')
        validate_queries(row, recipe, role)
        validate_controls(row, recipe, role, position)
        connections(row['connections'], row['encrypted_exchanges'], row['queries'], row['transport'])
        if role == 'original':
            require(row['snapshots'] == [], 'original substituted native cache snapshots')
            validate_original_cache(row, recipe)
        else:
            require(row['retained'] == [], 'native substituted original direct-state observations')
            if role == 'observer':
                validate_cache(row, recipe, position)
            else:
                require(row['snapshots'] == [], 'stock emitted cache observations')
    return ids


def comparison(records):
    details, totals = [], Counter()
    for position in load_spec()['positions']:
        for transport in load_spec()['transports']:
            counts = Counter()
            original, stock = [records[role, position]['results'] for role in ('original', 'stock')]
            for left, right in zip(original, stock, strict=True):
                if left['transport'] != transport:
                    continue
                for a, b in zip(left['replies'], right['replies'], strict=True):
                    for field in ('ad', 'do', 'ecs', 'peer_queries'):
                        if a[field] != b[field]:
                            counts[field] += 1
                    if a['answers'][0]['address'] != b['answers'][0]['address']:
                        counts['address'] += 1
                    if len(a['answers']) != len(b['answers']):
                        counts['signature_visibility'] += 1
            totals.update(counts)
            details.append(dict(position=position, transport=transport, profiles=16, compared_replies=40,
                                differences=dict(sorted(counts.items()))))
    return dict(schema=1, case=load_spec()['case'], schedule=load_spec()['schedule'], profiles=192, compared_replies=480,
                parent_control_processes=8, parent_control_replies=20, differences=dict(sorted(totals.items())), details=details,
                approval='pending independent review')


def verify(folder=FOLDER, *, require_current=True):
    paths = [folder / 'inputs.json', folder / 'original-legacy.json'] + [folder / f'{role}-{position}.json'
             for role in ('original', 'stock', 'observer') for position in load_spec()['positions']] + [folder / 'comparison.json']
    verify_group(ROOT, paths, GROUP_SHA, 'short-source ECS route comparison')
    records, ids = validated_routes(folder, RUST_SHA, validate, require_current=require_current)
    for position in load_spec()['positions']:
        stock, observer = [records[role, position] for role in ('stock', 'observer')]
        require(stock['daemon_sha256'] != observer['daemon_sha256'], 'short-source observer substituted stock executable')
        for left, right in zip(stock['results'], observer['results'], strict=True):
            for a, b in zip(left['replies'], right['replies'], strict=True):
                def plain(reply):
                    return {key: ([{k: v for k, v in answer.items() if k != 'ttl'} for answer in value] if key == 'answers' else value)
                            for key, value in reply.items() if key != 'reply_sha256'}
                require(plain(a) == plain(b), 'short-source observer changed reply or peer work')
    require(comparison(records) == json.loads((folder / 'comparison.json').read_bytes()), 'short-source comparison changed')
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'short-source socket eligibility and direct cache observations verified.')
