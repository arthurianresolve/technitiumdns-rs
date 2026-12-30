"""Verify held-peer expiry observations and direct retained scope state offline."""

from collections import Counter
import hashlib
import ipaddress
import json

from compare_resolver_validation import same_record
from encrypted_zero_denial_case import route_index
from expired_short_source_case import ROOT, INPUT, load_spec, parent, profiles, runner_source, source_paths, workload
from observe_s05_cache import validate_snapshots
from replay_resolver_service import require
from ecs_route_reports import validated_routes
from reviewed_evidence import verify_group
from verify_checked_ecs_routes import CHAIN, connections
from verify_short_source_ecs import query_wire, validate as validate_live
from verify_short_source_ecs import validate_controls, validate_identity, validate_row_identity
from verify_signed_zero_denial import digest


FOLDER = ROOT / 'evidence/s05/expired-short-source'
RUST_SHA = {
    '608c18b5': '3c803dec8b52e5a000c333347f114a982a2d3e7ecc53954fb68a75edda7f6438',
    'd91aae8d': 'bd2d843251f9272f6abae1f2803c1f5479d6f16d260f325b099792ef9db35a56',
    'a7330b6f': 'a198c20da12393e98e56db641e9eecc1b1d468e863fbfd6116b9158b7f8fcdf1',
    '0ffdc971': '719d4807892b8b1e5a209566e844ee49fa7fd8e82e362603a86f62a1b4d36830',
    'b142287c': '52e4ca20dcef937ec18285e5b7a47d1bf362c40c91fd27134d1dc8d9f410ff7e',
    'ee75756b': '95d191daed34a2cfed4054cae844c33a9832a4929abd9a8d3583cf947a0510f7',
}
GROUP_SHA = 'c0e157372391cf3e63276e08f707a41a3656eb759ba318aabd5d24d83f0369ef'


def validate_replies(row, spec, role, legacy):
    require(len(row['replies']) == 2, 'expired socket-client reply missing')
    _, reference = parent()
    counts = [1, 2] if not row['validating'] else [8, 9 if role == 'original' else 16]
    for index, (reply, step) in enumerate(zip(row['replies'], spec['steps'], strict=True)):
        expected = dict(phase=step['id'], id=spec['first_id'] + index, source=step['client_bind'], rcode=0,
                        ad=row['validating'], cd=False, do=row['validating'] or role != 'original',
                        ecs=dict(address=step['address'], source=step['source'], scope=step['peer_scope']),
                        peer_queries=counts[index], query_sha256=hashlib.sha256(query_wire(spec, step, index, legacy)).hexdigest())
        require(same_record({key: value for key, value in reply.items() if key not in ('answers', 'reply_sha256', 'held')}, expected)
                and digest(reply['reply_sha256']), 'expired client input, answer flags, scope or peer work differs')
        answers = [dict(name=spec['name'], type='A', address=step['peer_answer'], ttl=step['peer_ttl'])]
        if row['validating']:
            answers.append(dict(name=spec['name'], type='RRSIG', covered='A', algorithm=15, ttl=step['peer_ttl'], independently_valid=True))
        require(same_record(reply['answers'], answers), 'expired client returned stale data or a different proof/TTL')
        if legacy:
            frozen = reference['trial']['rows'][index]
            require(reply['query_sha256'] == hashlib.sha256(bytes.fromhex(frozen['query_hex'])).hexdigest() and
                    reply['reply_sha256'] == hashlib.sha256(bytes.fromhex(frozen['response_hex'])).hexdigest(),
                    'expired common original query or reply bytes differ from parent')
        if not index:
            require('held' not in reply, 'expired held-peer witness attached to the priming read')
        else:
            require(type(reply.get('held')) is dict, 'expired held-peer witness is missing')
            witness = reply['held']
            require(set(witness) == {'expiry_wait_ms', 'held_ms', 'client_before_peer_release',
                                     'held_query_sha256', 'peer_queries_before_release'} and
                    witness['client_before_peer_release'] is False and digest(witness['held_query_sha256']) and
                    type(witness['expiry_wait_ms']) is int and spec['wait_before_lookup_ms'] <= witness['expiry_wait_ms'] <= 3000 and
                    type(witness['held_ms']) is int and step['peer_delay_ms'] <= witness['held_ms'] <= 2000 and
                    type(witness['peer_queries_before_release']) is int and witness['peer_queries_before_release'] == counts[0],
                    'expired held-peer observation missing, early or outside the declared time bounds')


def validate_hold_events(row, events):
    held, = [(index, event) for index, event in enumerate(events) if event['event'] == 'held-query']
    observed, = [(index, event) for index, event in enumerate(events) if event['event'] == 'held-observation']
    witness = row['replies'][1]['held']
    require(held[1]['source'] == '127.0.0.1' and
            hashlib.sha256(bytes.fromhex(held[1]['query_hex'])).hexdigest() == witness['held_query_sha256'] and
            observed[1]['value'] == witness and held[0] < observed[0], 'expired raw held-query or witness binding differs')
    answered, = [(index, event) for index, event in enumerate(events) if event['event'] == 'peer-exchange' and
                 hashlib.sha256(bytes.fromhex(event['query_hex'])).hexdigest() == witness['held_query_sha256']]
    delivered, = [(index, event) for index, event in enumerate(events) if event['event'] == 'client-exchange' and
                  event['phase'] == row['replies'][1]['phase']]
    before = [event for event in events[:observed[0]] if event['event'] == 'peer-exchange']
    require(observed[0] < answered[0] < delivered[0] and len(before) == witness['peer_queries_before_release'] and
            not any(event['event'] == 'unexpected-early-client' for event in events),
            'expired raw release/answer order or positive peer observer differs')


def validate_queries(row, spec, role):
    expected = Counter({(spec['name'], 'A'): 2})
    if row['validating']:
        expected.update({key: 1 if role == 'original' else 2 for key in CHAIN})
    require(Counter((query['name'], query['type']) for query in row['queries']) == expected,
            'expired peer work or authenticated chain differs')
    leaves = [query for query in row['queries'] if query['type'] == 'A']
    require([query['ecs'] for query in leaves] == [dict(address=step['address'], source=step['source'], scope=0)
                                                  for step in spec['steps']] and
            leaves[1]['query_sha256'] == row['replies'][1]['held']['held_query_sha256'],
            'expired held request is not the selected broader-source peer query')
    for query in row['queries']:
        require(query['source'] == '127.0.0.1' and query['rd'] is True and query['cd'] is row['validating'] and
                query['do'] is (row['validating'] or role != 'original') and
                all(digest(query[key]) for key in ('query_sha256', 'reply_sha256')), 'expired peer flags or packet identity differs')
        options = [dict(code=5, data='080a0d0e0f')] if role != 'original' and row['validating'] else []
        if query['ecs'] is not None:
            value = query['ecs']
            data = (1 if row['family'] == 4 else 2).to_bytes(2, 'big') + bytes([value['source'], 0])
            data += ipaddress.ip_address(value['address']).packed[:(value['source'] + 7) // 8]
            options.append(dict(code=8, data=data.hex()))
        else:
            require(query['type'] != 'A', 'expired leaf request omitted ECS')
        require(same_record(query['options'], options), 'expired upstream options differ or trust lookup disclosed ECS')


def validate_original_cache(row, spec):
    require(len(row['retained']) == 3, 'expired original before/after direct observations missing')
    narrow = str(ipaddress.ip_network((spec['steps'][0]['address'], spec['steps'][0]['source'])))
    zero = '0.0.0.0/0' if row['family'] == 4 else '::/0'
    for index, records in enumerate(row['retained']):
        answers = [record for record in records if record['type'] == 'A']
        expected = {(narrow, '192.0.2.25')} | ({(zero, '192.0.2.99')} if index == 2 else set())
        require({(record['scope'], record['address']) for record in answers} == expected and len(answers) == len(expected) and
                Counter(record['type'] for record in records if record['type'] != 'A') ==
                Counter(['DNSKEY', 'DS'] if row['validating'] else []), 'expired original retained scope or trust objects differ')
        for record in records:
            old = record['type'] == 'A' and record['scope'] == narrow
            expired = old and index > 0
            lifetime = 1 if old else 90 if record['type'] == 'A' else 60
            fields = dict(type=record['type'], scope=record['scope'], address=record['address'], original_ttl=lifetime,
                          proof='Secure' if row['validating'] else 'Disabled', expired=expired, stale=expired,
                          special=None, special_rcode=None, soa_ttl=None, soa_minimum=None)
            require(same_record({key: value for key, value in record.items() if key != 'ttl'}, fields) and type(record['ttl']) is int and
                    (record['ttl'] == 30 if expired else lifetime - min(5, lifetime - 1) <= record['ttl'] <= lifetime) and
                    (record['type'] == 'A' or record['scope'] is record['address'] is None),
                    'expired original record freshness, proof or displayed stale TTL differs')


def validate_cache(row, spec, position):
    snapshots = row['snapshots']
    validate_snapshots(snapshots)
    require(len(snapshots) == 2 and [snapshot['event'] for snapshot in snapshots] == ['publish', 'publish'] and
            [snapshot['entry_count'] for snapshot in snapshots] == [1, 2], 'expired native publication or retained object count differs')
    networks = [str(ipaddress.ip_network((step['address'], step['source']))) for step in spec['steps']]
    zero = '0.0.0.0/0' if row['family'] == 4 else '::/0'
    for index, snapshot in enumerate(snapshots):
        require(snapshot['pid'] == row['process'] and snapshot['name'] == spec['name'] and
                type(snapshot['route']) is int and snapshot['route'] == route_index(position) and snapshot['generation'] == 0 and
                snapshot['ecs'] == networks[index] and snapshot['client_source'] == spec['steps'][index]['source'] and
                snapshot['unchecked'] is False and snapshot['need_signatures'] is True and snapshot['request_in_flight'] is False and
                snapshot['failure_count'] == snapshot['flight_count'] == 0 and
                {entry['network'] for entry in snapshot['entries']} == ({networks[0], zero} if index else {networks[0]}),
                'expired native route, lookup key, scope index or outstanding work differs')
        for entry in snapshot['entries']:
            old = entry['network'] == networks[0]
            source = spec['steps'][0 if old else 1]['source']
            require(entry['route'] == route_index(position) and type(entry['route']) is int and entry['generation'] == 0 and
                    entry['name'] == spec['name'] and entry['ecs'] == networks[0 if old else 1] and
                    entry['client_source'] == source and entry['validating'] is row['validating'] and
                    entry['unchecked'] is entry['retry'] is entry['negative_with_soa'] is False and
                    entry['positive'] is entry['eligible'] is entry['stale_allowed'] is entry['need_signatures'] is entry['signatures_requested'] is True and
                    entry['fresh'] is (not old or index == 0) and entry['selected'] is None and entry['scope_use'] == 'Covering' and
                    entry['answer_scope'] == f"Some(Reported({source if old else 0}))" and
                    type(entry['ttl']) is int and entry['ttl'] == (1 if old else 90),
                    'expired native retained lifetime, proof, source or stale eligibility differs')


def validate(record, role, position, *, require_current=True):
    spec = load_spec()
    assemblies = validate_identity(record, role, position, spec, source_paths, runner_source, INPUT, require_current=require_current)
    rows = record['results']
    require([(r['transport'], r['family'], r['validating'], r['kind'], r['repeat']) for r in rows] == list(profiles(spec, position)),
            'expired route/family/validation profile or repeat missing')
    ids = {row['process'] for row in rows}
    require(len(ids) == len(rows) and all(type(pid) is int and pid > 0 for pid in ids) and
            len({row['anchor_sha256'] for row in rows}) == len(rows), 'expired process or generated anchor reused')
    certs = [row['certificate_sha256'] for row in rows if row['transport'] in ('dot', 'doh')]
    require(len(certs) == len(set(certs)), 'expired certificate reused')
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
            require(row['snapshots'] == [], 'expired original substituted native snapshots')
            validate_original_cache(row, recipe)
        else:
            require(row['retained'] == [], 'expired native substituted original direct observations')
            if role == 'observer':
                validate_cache(row, recipe, position)
            else:
                require(row['snapshots'] == [], 'expired stock emitted private snapshots')
    return ids


def comparison(records):
    original, stock = [[row for position in load_spec()['positions'] for row in records[role, position]['results']]
                       for role in ('original', 'stock')]
    differences = Counter()
    for left, right in zip(original, stock, strict=True):
        for a, b in zip(left['replies'], right['replies'], strict=True):
            for field in ('do', 'peer_queries'):
                if a[field] != b[field]:
                    differences[field] += 1
            require({key: value for key, value in a.items() if key not in ('do', 'peer_queries', 'held', 'reply_sha256')} ==
                    {key: value for key, value in b.items() if key not in ('do', 'peer_queries', 'held', 'reply_sha256')},
                    'expired original and native matched reply fields differ')
    return dict(schema=1, case=load_spec()['case'], schedule=load_spec()['schedule'], compared_profiles=96,
                compared_replies=192, original_peer_queries=sum(row['replies'][-1]['peer_queries'] for row in original),
                rust_peer_queries=sum(row['replies'][-1]['peer_queries'] for row in stock), differences=dict(differences),
                matched_fields=['selected A', 'TTL 1 then 90', 'ECS source and scope', 'AD/CD', 'signature visibility',
                                'no outside-client reply during held refresh'], approval='pending independent review')


def verify(folder=FOLDER, *, require_current=True):
    paths = [folder / 'inputs.json', folder / 'live-parent-controls.json', folder / 'original-legacy.json'] + [
        folder / f'{role}-{position}.json' for role in ('original', 'stock', 'observer') for position in load_spec()['positions']]
    paths.append(folder / 'comparison.json')
    verify_group(ROOT, paths, GROUP_SHA, 'expired shorter-source comparison')
    live = json.loads((folder / 'live-parent-controls.json').read_bytes())
    ids = validate_live(live, 'original', 'legacy')
    records, ids = validated_routes(folder, RUST_SHA, validate, require_current=require_current, controls=ids)
    for position in load_spec()['positions']:
        stock, observer = [records[role, position] for role in ('stock', 'observer')]
        require(stock['daemon_sha256'] != observer['daemon_sha256'], 'expired observer substituted stock executable')
        for left, right in zip(stock['results'], observer['results'], strict=True):
            for a, b in zip(left['replies'], right['replies'], strict=True):
                require({key: value for key, value in a.items() if key not in ('reply_sha256', 'held')} ==
                        {key: value for key, value in b.items() if key not in ('reply_sha256', 'held')},
                        'expired observer changed a typed reply or peer work')
    require(comparison(records) == json.loads((folder / 'comparison.json').read_bytes()), 'expired typed comparison differs')
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'expiry exclusions, held-peer observations and capture refactor controls verified.')
