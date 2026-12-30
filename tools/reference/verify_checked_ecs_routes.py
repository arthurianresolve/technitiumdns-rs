"""Offline checks for source-bound CD/checked replies and route-specific cache partitions."""

from collections import Counter
import hashlib
import ipaddress
import json
import re
import struct

from committed_sources import source_digests
from checked_ecs_routes_case import ROOT, INPUT, load_spec, profiles, runner_source, source_paths
from compare_resolver_validation import same_record
from paired_rust_reports import candidates
from encrypted_zero_denial_case import route_index
from observe_s05_cache import validate_snapshots
from replay_resolver_service import require
from reviewed_evidence import verify_group
from runtime_qualification import qualify_runtime_source as validate_runtime_source
from verify_encrypted_zero_denial import connections as tls_connections
from verify_signed_zero_denial import digest, historical
from verify_zero_coexistence import validate_build


FOLDER = ROOT / 'evidence/s05/checked-ecs-routes'
NATIVE = 'evidence/s05/resolver-validation-ecs-native-candidate-a.json'
NATIVE_SHA = 'e93bde7d0b39feb41c430258bc622ebc85540594545aff98a0fed1451f2a13f6'
GROUP_SHA = '20b96088af9f93999cca4dd0ce7bf0003b3aa431b438347ca0bdb0ff0c7fdb6a'
CHAIN = [('.', 'DNSKEY'), ('com.', 'DS'), ('com.', 'DNSKEY'), ('example.com.', 'DS'),
         ('example.com.', 'DNSKEY'), ('lab.example.com.', 'DS'), ('lab.example.com.', 'DNSKEY')]


def query_wire(spec, family, index):
    config = spec['clients'][str(family)]
    address = ipaddress.ip_address(config['addresses'][index])
    name = b''.join(bytes([len(label)]) + label.encode('ascii') for label in spec['name'].rstrip('.').split('.')) + b'\0'
    ecs = struct.pack('!HBB', 1 if family == 4 else 2, config['source'], 0) + address.packed
    options = struct.pack('!HH', 8, len(ecs)) + ecs
    return (struct.pack('!HHHHHH', spec['first_id'] + index, 0x110 if spec['queries'][index]['cd'] else 0x100, 1, 0, 0, 1) +
            name + struct.pack('!HH', 1, 1) + b'\0' + struct.pack('!HHIH', 41, spec['udp_limit'], 0x8000, len(options)) + options)


def expected_reply(spec, family, index, scenario, role):
    source = ROOT / (spec['parent_reference'] if role == 'original' else NATIVE)
    if role != 'original':
        require(hashlib.sha256(source.read_bytes()).hexdigest() == NATIVE_SHA, 'checked route native parent changed')
    baseline = next(row for row in json.loads(source.read_bytes())['trials'] if row['scenario'] == scenario)['replies'][index]
    if family == 4:
        frozen_hash = (hashlib.sha256(bytes.fromhex(baseline['query_hex'])).hexdigest() if role == 'original' else
                       baseline['query_sha256'])
        require(hashlib.sha256(query_wire(spec, family, index)).hexdigest() == frozen_hash,
                'checked route IPv4 query bytes differ from the frozen parent')
    config = spec['clients'][str(family)]
    address = config['addresses'][index]
    cold = role == 'original' and index in (0, 2)
    if cold:
        address = str(ipaddress.ip_network((address, config['maximum']), strict=False).network_address)
    return dict(phase=baseline['phase'], id=baseline['id'], rcode=baseline['rcode'], ad=baseline['ad'],
                cd=baseline['cd'], do=True, ede=baseline['ede'], peer_queries=baseline['peer_queries'],
                ecs=dict(address=address, source=config['maximum'] if cold else config['source'], scope=config['maximum']),
                query_sha256=hashlib.sha256(query_wire(spec, family, index)).hexdigest()), baseline


def validate_replies(row, spec, role):
    require(len(row['replies']) == 6, 'checked route workload reply missing')
    for index, reply in enumerate(row['replies']):
        expected, parent = expected_reply(spec, row['family'], index, row['scenario'], role)
        require(same_record({key: value for key, value in reply.items() if key not in ('answers', 'reply_sha256')}, expected)
                and digest(reply['reply_sha256']), 'checked route reply, echo, flags, EDE, work or input bytes differ')
        require([{'A': 1, 'RRSIG': 46}.get(answer['type']) for answer in reply['answers']] == parent['answers'],
                'checked route answer shape differs')
        for answer in reply['answers']:
            require(answer['name'] == spec['name'] and type(answer['ttl']) is int and 55 <= answer['ttl'] <= spec['ttl'],
                    'checked route answer owner or TTL outside bounded lifetime')
            fields = {key: value for key, value in answer.items() if key != 'ttl'}
            expected = (dict(name=spec['name'], type='A', address=spec['address']) if answer['type'] == 'A' else
                        dict(name=spec['name'], type='RRSIG', covered='A', algorithm=15,
                             independently_valid=row['scenario'] == 'signed_ecs'))
            require(same_record(fields, expected), 'checked route answer data or independent signature control differs')


def validate_queries(row, spec, role):
    queries = row['queries']
    require(len(queries) == (9 if role == 'original' else 10), 'checked route peer request count differs')
    config = spec['clients'][str(row['family'])]
    left, right = [str(ipaddress.ip_network((config['addresses'][index], config['maximum']), strict=False).network_address)
                   for index in (0, 2)]
    leaves = [query for query in queries if query['type'] == 'A']
    expected = [left, right] if role == 'original' else [left, right, left]
    require([query['ecs'] for query in leaves] == [dict(address=address, source=config['maximum'], scope=0)
                                                  for address in expected], 'checked route peer ECS schedule differs')
    chain = [query for query in queries if query['type'] != 'A']
    require(Counter((query['name'], query['type']) for query in chain) == Counter(CHAIN),
            'checked route trust-chain request set differs')
    for index, query in enumerate(queries):
        require(query['source'] == '127.0.0.1' and query['rd'] is query['cd'] is query['do'] is True and
                all(digest(query[key]) for key in ('query_sha256', 'reply_sha256')),
                'checked route peer source, validation flags or wire identity differs')
        options = []
        if role != 'original' and index >= 2:
            options.append(dict(code=5, data='080a0d0e0f'))
        if query['type'] == 'A':
            require(query['name'] == spec['name'], 'checked route peer leaf owner differs')
            address = ipaddress.ip_address(query['ecs']['address'])
            data = struct.pack('!HBB', 1 if row['family'] == 4 else 2, config['maximum'], 0)
            data += address.packed[:(config['maximum'] + 7) // 8]
            options.append(dict(code=8, data=data.hex()))
        else:
            require(query['ecs'] is None, 'checked route ECS leaked into a trust query')
        require(same_record(query['options'], options), 'checked route upstream EDNS shape differs')


def connections(sessions, exchanges, queries, transport):
    if transport in ('dot', 'doh'):
        tls_connections(sessions, exchanges, queries, transport)
        return
    if transport == 'udp':
        require(sessions == exchanges == [], 'checked UDP route substituted stream observations')
        return
    require(transport == 'tcp' and len(exchanges) == len(queries) and
            [row['connection'] for row in sessions] == list(range(len(sessions))),
            'checked TCP route connection or exchange identity differs')
    counts = Counter()
    for exchange, query in zip(exchanges, queries, strict=True):
        require(type(exchange['connection']) is int and 0 <= exchange['connection'] < len(sessions) and
                exchange['transport'] == 'tcp' and
                all(exchange[key] == query[key] for key in ('query_sha256', 'reply_sha256')),
                'checked TCP route exchange binding differs')
        counts[exchange['connection']] += 1
    for index, session in enumerate(sessions):
        require(same_record(session, dict(connection=index, tls=None, alpn=None, source='127.0.0.1', requests=counts[index])),
                'checked TCP route source, request count or security attribution differs')


def validate_fallback(row, role, position, spec):
    names = ([] if role == 'original' or position == 'default' else
             [spec['fallback']['name']] + ([spec['fallback']['rule_name']] if position == 'native' else []))
    require(len(row['route_controls']) == len(row['fallback_queries']) == len(names),
            'checked route competing-route control missing')
    for name, control, query in zip(names, row['route_controls'], row['fallback_queries'], strict=True):
        require(same_record({key: value for key, value in control.items() if key not in ('query_sha256', 'reply_sha256')},
                            dict(name=name, rcode=0, ad=False, do=True, address=spec['fallback']['address'], ttl=0, peer_queries=1))
                and all(digest(control[key]) for key in ('query_sha256', 'reply_sha256')) and
                query['name'] == name and query['type'] == 'A' and query['source'] == '127.0.0.1' and
                query['ecs'] is None and query['options'] == [] and query['rd'] is query['do'] is True and query['cd'] is False,
                'checked route fallback received a workload request or failed readiness')
    connections(row['fallback_connections'], row['fallback_exchanges'], row['fallback_queries'], row['transport'])
    snapshots = row['fallback_snapshots']
    require(len(snapshots) == (len(names) if role == 'observer' else 0), 'checked fallback cache observation missing')
    if role == 'observer' and names:
        validate_snapshots(snapshots)
        for index, (snapshot, name) in enumerate(zip(snapshots, names, strict=True)):
            require(snapshot['name'] == name and snapshot['pid'] == row['process'] and snapshot['event'] == 'publish' and
                    type(snapshot['route']) is int and snapshot['route'] == index and snapshot['entries'] == [] and
                    all(type(snapshot[key]) is int and snapshot[key] == 0 for key in
                        ('generation', 'entry_count', 'scope_count', 'failure_count', 'flight_count', 'bytes')) and
                    snapshot['request_in_flight'] is False, 'checked fallback retained data or pending work')


def validate_cache(row, spec, position):
    rows = row['snapshots']
    validate_snapshots(rows)
    require(len(rows) == 6 and [snapshot['event'] for snapshot in rows] == ['publish', 'warm'] * 3 and
            [snapshot['entry_count'] for snapshot in rows] == [1, 1, 2, 2, 3, 3],
            'checked route cache publication or partition count differs')
    config = spec['clients'][str(row['family'])]
    left, right = [str(ipaddress.ip_network((config['addresses'][index], config['maximum']), strict=False))
                   for index in (0, 2)]
    for index, snapshot in enumerate(rows):
        network = right if index in (2, 3) else left
        require(snapshot['pid'] == row['process'] and snapshot['name'] == spec['name'] and
                type(snapshot['route']) is int and snapshot['route'] == route_index(position) and
                snapshot['generation'] == 0 and snapshot['failure_count'] == 0 and snapshot['flight_count'] == 0 and
                snapshot['scope_count'] == snapshot['entry_count'] and snapshot['request_in_flight'] is False and
                snapshot['need_signatures'] is True and snapshot['unchecked'] is (index < 4) and
                snapshot['ecs'] == network and snapshot['client_source'] == config['source'],
                'checked route cache lookup, process, route or work accounting differs')
        expected = {(left, True)} | ({(right, True)} if index >= 2 else set()) | ({(left, False)} if index >= 4 else set())
        require({(entry['ecs'], entry['unchecked']) for entry in snapshot['entries']} == expected,
                'checked and unchecked route cache partitions merged')
        for entry in snapshot['entries']:
            lifetime = 5 if row['scenario'] != 'signed_ecs' and not entry['unchecked'] else spec['ttl']
            require(entry['route'] == route_index(position) and type(entry['route']) is int and entry['generation'] == 0 and
                    entry['name'] == spec['name'] and entry['network'] == entry['ecs'] and
                    entry['validating'] is entry['need_signatures'] is entry['signatures_requested'] is entry['positive'] is True and
                    entry['client_source'] == config['source'] and entry['negative_with_soa'] is entry['retry'] is False and
                    entry['fresh'] is entry['eligible'] is True and entry['scope_use'] == 'Covering' and
                    entry['answer_scope'] == f"Some(Reported({config['maximum']}))" and
                    entry['stale_allowed'] is (row['scenario'] == 'signed_ecs' and not entry['unchecked']) and
                    type(entry['ttl']) is int and max(1, lifetime - 5) <= entry['ttl'] <= lifetime,
                    'checked route retained entry policy, network or lifetime differs')
        if snapshot['event'] == 'warm':
            selected, = [entry for entry in snapshot['entries'] if entry['selected']]
            require(selected['ecs'] == network and selected['unchecked'] is (index < 4),
                    'checked route selected the wrong scope or CD partition')


def validate_original_cache(row, spec):
    require(len(row['retained']) == 6, 'checked original direct cache observation missing')
    config = spec['clients'][str(row['family'])]
    left, right = [str(ipaddress.ip_network((config['addresses'][index], config['maximum']), strict=False))
                   for index in (0, 2)]
    valid = row['scenario'] == 'signed_ecs'
    for index, records in enumerate(row['retained']):
        answers = [record for record in records if record['type'] == 'A']
        require({record['scope'] for record in answers} == ({left} if index < 2 else {left, right}) and
                len(answers) == (1 if index < 2 else 2) and
                Counter(record['type'] for record in records if record['type'] != 'A') == Counter(['DNSKEY', 'DS']),
                'checked original retained scope or trust objects differ')
        for record in records:
            bad = record['type'] == 'A' and not valid
            fields = dict(type=record['type'], scope=record['scope'], address=spec['address'] if record['type'] == 'A' and valid else None,
                          original_ttl=10 if bad else spec['ttl'], proof='Unknown' if bad else 'Secure', expired=False,
                          stale=False, special='BadCache' if bad else None, special_rcode='ServerFailure' if bad else None,
                          soa_ttl=None, soa_minimum=None)
            require(same_record({key: value for key, value in record.items() if key != 'ttl'}, fields) and
                    (record['type'] == 'A' or record['scope'] is None) and type(record['ttl']) is int and
                    max(1, fields['original_ttl'] - 5) <= record['ttl'] <= fields['original_ttl'],
                    'checked original retained proof, error class or lifetime differs')


def validate(record, role, position, *, require_current=True):
    spec, commit = load_spec(), record['source_commit']
    require(record['schema'] == 1 and record['case'] == spec['case'] and record['schedule'] == spec['schedule'] and
            record['role'] == role and record['position'] == position and
            (position != 'legacy' or role == 'original'), 'checked route capture identity differs')
    require(record['source_sha256'] == source_digests(ROOT, commit, source_paths(commit)) and
            record['source_sha256'][INPUT] == hashlib.sha256((ROOT / INPUT).read_bytes()).hexdigest(),
            'checked route source or independent workload differs')
    tools = record['tools']
    require({key: tools[key] for key in ('dnspython', 'cryptography', 'h2')} ==
            dict(dnspython='2.9.2', cryptography='51.0.1', h2='4.3.0') and
            re.fullmatch(r'3\.13\.\d+', tools['python']) and tools['openssl'].startswith('OpenSSL ') and
            tools['openssl_cli'].startswith('OpenSSL '), 'checked route development tool identity differs')
    if role == 'original':
        require(record['sdk'] == '10.0.405' and digest(record['runner_sha256']) and
                record['runner_overlay_sha256'] == hashlib.sha256(runner_source(historical(
                    commit, 'tools/reference/ResolverValidation/Program.cs').decode(), position).encode()).hexdigest() and
                record['observer_sha256'] == hashlib.sha256(historical(commit, 'tools/reference/signed_zero_denial_original.cs')).hexdigest(),
                'checked route original runner or observer source differs')
        assemblies = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in
                      json.loads((ROOT / spec['parent_reference']).read_bytes())['provenance']['assemblies']}
    else:
        validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
        validate_build(record, role, require_current=require_current)
        assemblies = None
    rows = record['results']
    require([(r['transport'], r['family'], r['scenario'], r['repeat']) for r in rows] == list(profiles(spec, position)),
            'checked route profile or repeat missing')
    ids = {row['process'] for row in rows}
    require(len(ids) == len(rows) and all(type(pid) is int and pid > 0 for pid in ids), 'checked route process reused')
    for row in rows:
        require(row['fixture_chain_verified'] is True and row['fixture_leaf_valid'] is (row['scenario'] == 'signed_ecs') and
                row['loaded_assemblies'] == assemblies and
                same_record(row['authority'], dict(rcode=0, aa=True, address=spec['authority']['address'], peer_queries=0)) and
                re.fullmatch(r'net:\[\d+\]', row['namespace']) and re.fullmatch(r'net:\[\d+\]', row['outer_namespace']) and
                row['namespace'] != row['outer_namespace'] and row['interfaces'] == ['lo'] and
                digest(row['anchor_sha256']) and digest(row['raw_capture_sha256']) and
                (digest(row['certificate_sha256']) if row['transport'] in ('dot', 'doh') else row['certificate_sha256'] is None),
                'checked route fixture, authority, namespace or artifact identity differs')
        require((type(row['runtime']) is str and re.fullmatch(r'10\.0\.\d+', row['runtime']) and
                 row['framework'] == '.NET ' + row['runtime']) if role == 'original' else
                row['runtime'] is row['framework'] is None, 'checked route actual runtime identity differs')
        validate_replies(row, spec, role)
        validate_queries(row, spec, role)
        connections(row['connections'], row['encrypted_exchanges'], row['queries'], row['transport'])
        validate_fallback(row, role, position, spec)
        if role == 'original':
            require(row['snapshots'] == [], 'original substituted native cache observations')
            validate_original_cache(row, spec)
        else:
            require(row['retained'] == [], 'native substituted original cache observations')
            if role == 'stock':
                require(row['snapshots'] == [], 'stock emitted cache observations')
            else:
                validate_cache(row, spec, position)
    return ids


def comparison(records):
    differences, details = Counter(), []
    for position in load_spec()['positions']:
        for transport in load_spec()['transports']:
            counts = Counter()
            original, stock = [records[role, position]['results'] for role in ('original', 'stock')]
            for left, right in zip(original, stock, strict=True):
                if left['transport'] != transport:
                    continue
                for a, b in zip(left['replies'], right['replies'], strict=True):
                    for field in ('rcode', 'ad', 'cd', 'do', 'ecs', 'ede', 'peer_queries'):
                        if a[field] != b[field]:
                            counts[field] += 1
                    require([{key: value for key, value in answer.items() if key != 'ttl'} for answer in a['answers']] ==
                            [{key: value for key, value in answer.items() if key != 'ttl'} for answer in b['answers']],
                            'checked route original and native answer data differ')
            details.append(dict(position=position, transport=transport, profiles=8, compared_replies=48,
                                differences=dict(sorted(counts.items()))))
            differences.update(counts)
    return dict(schema=1, case=load_spec()['case'], schedule=load_spec()['schedule'], profiles=96, compared_replies=576,
                parent_control_processes=4, parent_control_replies=24, differences=dict(sorted(differences.items())),
                details=details, approval='pending independent review')


def rust_reports(folder, *, require_current):
    return candidates(folder, {
        '608c18b5': '5d3186a4c6ec5e7bd53bdb08d4496a1d77fc1c21136d5b16e550c27456c0a4fe',
        'd91aae8d': 'bd5f9c23e32240580a98ebcdb662913213c8393e411e59d4594aedb9153376e1',
        'a7330b6f': '2240fa61a712fbb714cf0ca5669517e9a9d71690f7100d2b4c3324549931ed23',
        '0ffdc971': 'e33c63b566d222de81e8f2b904bbe5dc0ad10cb775247e2d759f9e953baf6568',
        'b142287c': 'a545db2b22592058d607759c1896f499c5db432aa4ee8fcec1e0c041349a8205',
    'ee75756b': '712146eadc88fde67f6f557c9fb21e8b8837a76b545915ee6fe0f95182f67dfa',
    }, require_current=require_current, positions=load_spec()['positions'])


def verify(folder=FOLDER, *, require_current=True):
    paths = [folder / 'inputs.json', folder / 'original-legacy.json'] + [folder / f'{role}-{position}.json'
             for role in ('original', 'stock', 'observer') for position in load_spec()['positions']] + [folder / 'comparison.json']
    verify_group(ROOT, paths, GROUP_SHA, 'CD/checked route comparison')
    rust = rust_reports(folder, require_current=require_current)
    records, ids = {}, set()
    for role, positions in (('original', ['legacy', *load_spec()['positions']]),
                            ('stock', load_spec()['positions']), ('observer', load_spec()['positions'])):
        for position in positions:
            record = (json.loads((folder / f'original-{position}.json').read_bytes())
                      if role == 'original' else rust[f'{role}-{position}'])
            observed = validate(record, role, position, require_current=require_current)
            require(ids.isdisjoint(observed), 'checked route process reused between captures')
            ids.update(observed)
            records[role, position] = record
    for position in load_spec()['positions']:
        left, right = (records[role, position] for role in ('stock', 'observer'))
        require(left['daemon_sha256'] != right['daemon_sha256'], 'checked cache observer substituted stock executable')
        for a, b in zip(left['results'], right['results'], strict=True):
            for x, y in zip(a['replies'], b['replies'], strict=True):
                plain = lambda reply: {key: ([{k: v for k, v in answer.items() if k != 'ttl'} for answer in value]
                                            if key == 'answers' else value)
                                       for key, value in reply.items() if key != 'reply_sha256'}
                require(plain(x) == plain(y), 'checked route observer changed the response or peer work')
    require(comparison(records) == json.loads((folder / 'comparison.json').read_bytes()), 'checked route comparison differs')
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'CD/checked route daemons, reply controls and cache partitions verified.')
