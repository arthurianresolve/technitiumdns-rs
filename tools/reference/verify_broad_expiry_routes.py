"""Verify live-narrow / expired-broad route comparisons without capture libraries."""

from collections import Counter
import hashlib
import ipaddress
import struct
import json

from broad_expiry_routes_case import ROOT, INPUT, load_spec, profiles, runner_source, source_paths, workload
from compare_resolver_validation import same_record
from verify_short_source_ecs import query_wire
from verify_signed_zero_denial import digest
from encrypted_zero_denial_case import route_index
from observe_s05_cache import validate_snapshots
from reviewed_evidence import verify_group
from verify_checked_ecs_routes import CHAIN, connections
from verify_short_source_ecs import validate_controls, validate_identity, validate_row_identity
from replay_resolver_service import require
from ecs_route_reports import validated_routes

FOLDER = ROOT / 'evidence/s05/broad-expiry-routes'
POSITIONS = ('default', 'conditional', 'native')
RUST_SHA = {
    '608c18b5': 'bf3f93a7d451368873e8d437c0bfc153b4da6d6aaf2ca04a9d42463d8076793e',
    'd91aae8d': 'a95b21a1fc77a11ab805882386e568abe8585d917647d55170b27c6593b124d7',
    'a7330b6f': 'd48b6ae8e6b66fc4b8f0cfe392b7dace60ed0140dbc86fd2691f408d8a7c44bc',
    '0ffdc971': '66aaa44e2a9c3f030d98bbe9a3b47166311d0bf80e110e6e66aede4cd7f1da0b',
    'b142287c': 'c19285a2eb47f85510c591193d71d582c16986a409462154eebc3454581eaa96',
    'ee75756b': '19ca15c3eea83d917d73e3cbe8d42217a6f0ad1393e6a752745fe3b7082e3eb0',
}
GROUP_SHA = '9b5dfd3c92a7b8e70efd3419bf41816dca9cc87e88281cb2abd56abd3e6cd4bb'


def compare_parent(record):
    spec = load_spec()
    reference = json.loads((ROOT / spec['parent_reference']).read_bytes())
    baseline = json.loads((ROOT / 'evidence/s05/resolver-validation-ecs-reference.json').read_bytes())
    assemblies = {r['identity'].split(', ', 1)[0]: r['sha256'] for r in baseline['provenance']['assemblies']}
    parent_assemblies = {r['identity'].split(', ', 1)[0]: r['sha256'] for r in reference['provenance']['assemblies']}
    count = 0
    require(record['role'] == 'original' and record['position'] == 'legacy' and len(record['results']) == 2,
            'broad-expiry parent role or repeats changed')
    for row in record['results']:
        require(row['loaded_assemblies'] == assemblies and all(assemblies[name] == value for name, value in parent_assemblies.items()),
                'broad-expiry parent loaded identity differs')
        require(len(row['replies']) == 3 and len(row['retained']) == 4 and len(row['queries']) == 3,
                'broad-expiry parent observations missing')
        previous = 0
        for reply, original in zip(row['replies'], reference['trial']['rows'], strict=True):
            require(reply['phase'] == original['id'] and
                    reply['query_sha256'] == hashlib.sha256(bytes.fromhex(original['query_hex'])).hexdigest() and
                    reply['reply_sha256'] == hashlib.sha256(bytes.fromhex(original['response_hex'])).hexdigest() and
                    reply['peer_queries'] - previous == original['peer_requests'],
                    'broad-expiry parent client bytes or peer work changed')
            previous = reply['peer_queries']
            count += 1
        retained = row['retained'][2]
        require(Counter((r['scope'], r['address'], r['expired']) for r in retained) ==
                Counter((r['scope'], r['address'], r['expired']) for r in reference['trial']['retained']),
                'broad-expiry parent retained objects changed')
        for actual in retained:
            if actual['expired']:
                require(actual['ttl'] == reference['comparison']['expired_broad_ttl'], 'broad-expiry parent expired TTL differs')
            else:
                low, high = reference['comparison']['live_narrow_ttl_range']
                require(low <= actual['ttl'] <= high, 'broad-expiry parent live TTL escaped the recorded bound')
        require(row['replies'][2]['expiry_wait_ms'] >= reference['comparison']['wait_before_lookup_ms'],
                'broad-expiry parent expiry wait missing')
    return dict(compared_original_processes=2, compared_replies=count, compared_peer_exchanges=6,
                parent_input_sha256=spec['parent_input_sha256'], parent_reference_sha256=spec['parent_reference_sha256'],
                result='exact common client packets and typed peer/cache observations')


def validate_replies(row, spec, role, legacy=False):
    original, validating = role == 'original', row['validating']
    counts = [8, 9, 10, 10] if original else [8, 16, 16, 16]
    if not validating:
        counts = [1, 2, 3, 3] if original else [1, 2, 2, 2]
    require(len(row['replies']) == len(spec['steps']), 'broad-expiry workload phase missing')
    for index, (reply, step) in enumerate(zip(row['replies'], spec['steps'], strict=True)):
        selected = index if index < 2 else 2 if original else 0
        expected = dict(phase=step['id'], id=spec['first_id'] + index, source=step['client_bind'], rcode=0,
                        ad=validating, cd=False, do=validating or not original,
                        ecs=dict(address=step['address'], source=step['source'], scope=spec['steps'][selected]['peer_scope']),
                        peer_queries=counts[index], query_sha256=hashlib.sha256(query_wire(spec, step, index, legacy)).hexdigest())
        if index == 2:
            require(type(reply.get('expiry_wait_ms')) is int and reply['expiry_wait_ms'] >= spec['wait_before_lookup_ms'],
                    'broad-expiry lookup preceded the declared wait')
            expected['expiry_wait_ms'] = reply['expiry_wait_ms']
        require(same_record({key: value for key, value in reply.items() if key not in ('answers', 'reply_sha256')}, expected) and
                digest(reply['reply_sha256']), 'broad-expiry reply flags, scope, work, source or input differs')
        address = spec['steps'][selected]['peer_answer']
        answers = [dict(name=spec['name'], type='A', address=address)]
        if validating:
            answers.append(dict(name=spec['name'], type='RRSIG', covered='A', algorithm=15, independently_valid=True))
        ttl = spec['steps'][selected]['peer_ttl']
        low = ttl if index < 2 or index == 2 and original else max(1, ttl - 5)
        require(same_record([{key: value for key, value in rr.items() if key != 'ttl'} for rr in reply['answers']], answers) and
                all(type(rr['ttl']) is int and low <= rr['ttl'] <= ttl for rr in reply['answers']),
                'broad-expiry selected RRset, independent proof or lifetime differs')


def validate_queries(row, spec, role):
    original = role == 'original'
    expected = Counter({(spec['name'], 'A'): 3 if original else 2})
    if row['validating']:
        expected.update({key: 1 if original else 2 for key in CHAIN})
    require(Counter((query['name'], query['type']) for query in row['queries']) == expected,
            'broad-expiry leaf or authenticated-chain peer work differs')
    leaves = [query for query in row['queries'] if query['type'] == 'A']
    require(same_record([query['ecs'] for query in leaves],
                        [dict(address=step['address'], source=step['source'], scope=0)
                         for step in spec['steps'][:3 if original else 2]]), 'broad-expiry peer source or scope differs')
    for query in row['queries']:
        require(query['source'] == '127.0.0.1' and query['rd'] is True and query['cd'] is row['validating'] and
                query['do'] is (row['validating'] or not original) and
                all(digest(query[key]) for key in ('query_sha256', 'reply_sha256')),
                'broad-expiry peer flags, source or packet binding differs')
        options = [dict(code=5, data='080a0d0e0f')] if not original and row['validating'] else []
        if query['type'] == 'A':
            subnet = query['ecs']
            address = ipaddress.ip_address(subnet['address'])
            data = struct.pack('!HBB', 1 if address.version == 4 else 2, subnet['source'], 0)
            data += address.packed[:(subnet['source'] + 7) // 8]
            options.append(dict(code=8, data=data.hex()))
        else:
            require(query['ecs'] is None, 'broad-expiry ECS leaked into a trust query')
        require(same_record(query['options'], options), 'broad-expiry peer option bytes differ')


def networks(spec):
    return [str(ipaddress.ip_network((step['address'], step['peer_scope']), strict=False)) for step in spec['steps'][:3]]


def validate_original_cache(row, spec):
    require(len(row['retained']) == len(spec['steps']) + 1, 'broad-expiry original before/after state missing')
    scopes = networks(spec)
    for index, records in enumerate(row['retained']):
        count = 1 if index == 0 else 2 if index <= 2 else 3
        expected = Counter((scopes[i], spec['steps'][i]['peer_answer']) for i in range(count))
        require(Counter((r['scope'], r['address']) for r in records if r['type'] == 'A') == expected and
                Counter(r['type'] for r in records if r['type'] != 'A') == Counter(['DNSKEY', 'DS'] if row['validating'] else []),
                'broad-expiry original live, expired or refreshed objects differ')
        for record in records:
            expired = index >= 2 and record['type'] == 'A' and record['scope'] == scopes[1]
            ttl = (spec['steps'][scopes.index(record['scope'])]['peer_ttl'] if record['type'] == 'A' else 60)
            require(record['expired'] is record['stale'] is expired and record['original_ttl'] == ttl and
                    record['proof'] == ('Secure' if row['validating'] else 'Disabled') and
                    record['special'] is record['special_rcode'] is record['soa_ttl'] is record['soa_minimum'] is None and
                    type(record['ttl']) is int and (record['ttl'] == 30 if expired else max(1, ttl - 5) <= record['ttl'] <= ttl) and
                    (record['type'] == 'A' or record['scope'] is record['address'] is None),
                    'broad-expiry original expiry flag, proof or lifetime differs')


def validate_cache(row, spec, position):
    snapshots = row['snapshots']
    validate_snapshots(snapshots)
    require([snapshot['event'] for snapshot in snapshots] == ['publish', 'publish', 'warm', 'warm'],
            'broad-expiry native publication or warm selection missing')
    scopes = networks(spec)
    narrow_charge = None
    for index, snapshot in enumerate(snapshots):
        step = spec['steps'][index]
        lookup = step['address'] + '/' + str(step['source'])
        expected = [scopes[0], scopes[1]] if index == 1 else [scopes[0]]
        require(snapshot['pid'] == row['process'] and snapshot['route'] == route_index(position) and snapshot['generation'] == 0 and
                snapshot['name'] == spec['name'] and snapshot['ecs'] == lookup and snapshot['client_source'] == step['source'] and
                snapshot['need_signatures'] is True and snapshot['unchecked'] is snapshot['request_in_flight'] is snapshot['truncated'] is False and
                snapshot['failure_count'] == snapshot['flight_count'] == 0 and
                snapshot['entry_count'] == snapshot['scope_count'] == len(expected) and
                Counter(entry['network'] for entry in snapshot['entries']) == Counter(expected),
                'broad-expiry native lookup, expired-scope cleanup or work accounting differs')
        for entry in snapshot['entries']:
            source = spec['steps'][0 if entry['network'] == scopes[0] else 1]
            require(entry['route'] == route_index(position) and entry['generation'] == 0 and entry['name'] == spec['name'] and
                    entry['ecs'] == source['address'] + '/' + str(source['source']) and entry['client_source'] == source['source'] and
                    entry['scope_use'] == 'Covering' and entry['answer_scope'] == f"Some(Reported({source['peer_scope']}))" and
                    entry['validating'] is row['validating'] and entry['ttl'] == source['peer_ttl'] and
                    entry['fresh'] is entry['eligible'] is entry['positive'] is entry['need_signatures'] is
                    entry['signatures_requested'] is entry['stale_allowed'] is True and
                    entry['unchecked'] is entry['retry'] is entry['negative_with_soa'] is False and
                    entry['selected'] is (None if index < 2 else True),
                    'broad-expiry retained object, lifetime, source, proof or actual selection differs')
            if entry['network'] == scopes[0]:
                if narrow_charge is None:
                    narrow_charge = entry['charge']
                require(entry['charge'] == narrow_charge, 'broad-expiry live narrow reservation changed')
        if index >= 2:
            require(snapshot['cached'] is True and snapshot['bytes'] == snapshots[0]['bytes'] == narrow_charge and
                    snapshots[1]['bytes'] > snapshot['bytes'], 'broad-expiry dead entry still charged or warm read missed')


def validate(record, role, position, *, require_current=True):
    spec = load_spec()
    assemblies = validate_identity(record, role, position, spec, source_paths, runner_source, INPUT, require_current=require_current)
    rows = record['results']
    require([(r['transport'], r['family'], r['validating'], r['kind'], r['repeat']) for r in rows] == list(profiles(spec, position)),
            'broad-expiry route profiles, validation settings or repeats missing')
    ids = {row['process'] for row in rows}
    require(len(ids) == len(rows) and all(type(pid) is int and pid > 0 for pid in ids), 'broad-expiry process reused')
    require(len({row['anchor_sha256'] for row in rows}) == len(rows), 'broad-expiry generated anchor reused')
    certificates = [row['certificate_sha256'] for row in rows if row['transport'] in ('dot', 'doh')]
    require(len(set(certificates)) == len(certificates), 'broad-expiry generated certificate reused')
    for row in rows:
        recipe = workload(spec, row['family'], row['kind'], position == 'legacy')
        validate_row_identity(row, assemblies)
        validate_replies(row, recipe, role, position == 'legacy')
        validate_queries(row, recipe, role)
        validate_controls(row, recipe, role, position)
        connections(row['connections'], row['encrypted_exchanges'], row['queries'], row['transport'])
        require(len(row['connections']) == (0 if row['transport'] == 'udp' else 1 if role == 'original' else 2),
                'broad-expiry connection count differs')
        if role == 'original':
            require(row['snapshots'] == [], 'broad-expiry original substituted native state')
            validate_original_cache(row, recipe)
        else:
            require(row['retained'] == [], 'broad-expiry native substituted original state')
            if role == 'observer':
                validate_cache(row, recipe, position)
            else:
                require(row['snapshots'] == [], 'broad-expiry stock emitted observer state')
    return ids


def comparison(records):
    def typed(reply):
        return {key: ([{k: v for k, v in rr.items() if k != 'ttl'} for rr in value] if key == 'answers' else value)
                for key, value in reply.items() if key not in ('reply_sha256', 'expiry_wait_ms')}
    differences = Counter()
    for position in POSITIONS:
        for original, stock, observer in zip(*(records[role, position]['results'] for role in ('original', 'stock', 'observer')), strict=True):
            for left, right, observed in zip(original['replies'], stock['replies'], observer['replies'], strict=True):
                for field in ('ad', 'do', 'ecs', 'peer_queries'):
                    differences[field] += int(left[field] != right[field])
                differences['address'] += int(left['answers'][0]['address'] != right['answers'][0]['address'])
                differences['ttl'] += int(left['answers'][0]['ttl'] != right['answers'][0]['ttl'])
                require(same_record(typed(right), typed(observed)) and
                        all(abs(a['ttl'] - b['ttl']) <= 1 for a, b in zip(right['answers'], observed['answers'], strict=True)),
                        'broad-expiry observer changed client results, TTL or peer work')
    return dict(schema=1, case=load_spec()['case'], schedule=load_spec()['schedule'], compared_profiles=96, compared_replies=384,
                differences={key: value for key, value in sorted(differences.items()) if value},
                original_peer_queries=sum(len(row['queries']) for position in POSITIONS for row in records['original', position]['results']),
                rust_peer_queries=sum(len(row['queries']) for position in POSITIONS for row in records['stock', position]['results']),
                approval='pending independent review')


def evidence_paths(folder=FOLDER):
    return [folder / 'inputs.json', folder / 'original-legacy.json', folder / 'parent-comparison.json',
            *[folder / f'{role}-{position}.json' for role in ('original', 'stock', 'observer') for position in POSITIONS],
            folder / 'comparison.json']


def verify(folder=FOLDER, *, require_current=True):
    verify_group(ROOT, evidence_paths(folder), GROUP_SHA, 'live narrow after broad expiry')
    records, ids = validated_routes(folder, RUST_SHA, validate, require_current=require_current)
    require(compare_parent(records['original', 'legacy']) == json.loads((folder / 'parent-comparison.json').read_bytes()),
            'broad-expiry common original comparison differs')
    require(comparison(records) == json.loads((folder / 'comparison.json').read_bytes()), 'broad-expiry comparison differs')
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'broad-expiry route trials, parent controls and actual live-narrow selections verified.')
