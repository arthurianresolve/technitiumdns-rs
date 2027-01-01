"""Verify source-zero route comparisons without optional capture dependencies."""

from collections import Counter
import hashlib
import ipaddress
import struct
import json

from replay_resolver_service import require
from ecs_route_reports import validated_routes
from source_zero_routes_case import ROOT, INPUT, load_spec, profiles, runner_source, source_paths, workload
from compare_resolver_validation import same_record
from encrypted_zero_denial_case import route_index
from observe_s05_cache import validate_snapshots
from verify_checked_ecs_routes import CHAIN, connections
from verify_short_source_ecs import (query_wire, validate_controls, validate_identity, validate_row_identity)
from verify_signed_zero_denial import digest


FOLDER = ROOT / 'evidence/s05/source-zero-routes-58463a79'

POSITIONS = ('default', 'conditional', 'native')
RUST_SHA = {
    '608c18b5': '26c9533c3fed75668f7477ea16e35215ba0f185af01d95e85141dff061655408',
    'd91aae8d': 'e0fdeb29df704486dbde2d9b482f62c7c3c22021f24f0d730b825df929c809c6',
    'a7330b6f': '89679001c82d939c2e27ee15b8650fbdc864eeb45549866d75aa8ec373560723',
    '0ffdc971': 'ede06f99cd564ed0ed436a9d1c5ecd5156e2aca1b2837021e4909a59df11cfeb',
    'b142287c': 'c6e7d5a260d659788ce3b13c9f74071a3dab6183a4bad60480721893b617b59a',
    'ee75756b': '4542d027d87b232fb5f610241ac9ac14e5b9beb64f1ca9d75a781754a06f3b09',
    '58463a79': '8c260f1f290ab8899b37c9c1eb0ebd71b5d8df3a73df5d7c2c78822b6139f7e3',
}
RUST_CURRENT = '58463a79'
GROUP_SHA = 'd774f2c8c9396b7f2011c11d2219cbc75705768d55d7ac3f0bb2e6be39d41eb3'


def compare_parent(record):
    spec = load_spec()
    reference = json.loads((ROOT / spec['parent_reference']).read_bytes())
    parent, = reference['trials']
    assemblies = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in reference['provenance']['assemblies']}
    baseline = json.loads((ROOT / 'evidence/s05/resolver-validation-ecs-reference.json').read_bytes())
    expected = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in baseline['provenance']['assemblies']}
    count = 0
    for row in record['results']:
        require(record['role'] == 'original' and record['position'] == 'legacy' and row['loaded_assemblies'] == expected and
                all(row['loaded_assemblies'][name] == value for name, value in assemblies.items()),
                'source-zero parent original identity differs')
        previous = 0
        for index, (reply, cache) in enumerate(zip(row['replies'], row['retained'], strict=True)):
            require(reply['phase'] == parent['step_ids'][index] and reply['id'] == 33000 + index and
                    reply['query_sha256'] == hashlib.sha256(bytes.fromhex(parent['client_queries'][index])).hexdigest() and
                    reply['peer_queries'] - previous == parent['peer_requests'][index] and
                    reply['rcode'] == 0 and reply['ad'] is reply['cd'] is reply['do'] is False,
                    'source-zero parent client schedule, flags or peer work changed')
            previous = reply['peer_queries']
            require(len(reply['answers']) == 1 and reply['answers'][0]['type'] == 'A' and
                    reply['answers'][0]['address'] == parent['client_addresses'][index] and
                    115 <= reply['answers'][0]['ttl'] <= 120 and
                    (None if reply['ecs'] is None else reply['ecs']['scope']) == parent['client_scopes'][index],
                    'source-zero parent answer, TTL or public scope changed')
            retained = [dict(scope=r['scope'], address=r['address'], expired=r['expired']) for r in cache if r['type'] == 'A']
            require(Counter(tuple(sorted(r.items())) for r in retained) ==
                    Counter(tuple(sorted(r.items())) for r in parent['retained_cache'][index]),
                    'source-zero parent retained cache changed')
            count += 1
        leaf = [query for query in row['queries'] if query['type'] == 'A']
        require(len(leaf) == 2 and (leaf[0]['ecs'] is not None) is parent['source_zero_upstream_ecs'] and
                leaf[1]['ecs']['source'] == parent['ordinary_upstream_ecs_source'], 'source-zero parent disclosure changed')
    require(count == 8, 'source-zero parent repeats missing')
    return dict(compared_replies=count, compared_original_processes=2, parent_input_sha256=spec['parent_input_sha256'],
                parent_reference_sha256=spec['parent_reference_sha256'], result='matching common original client inputs')



def validate_replies(row, spec, role, legacy=False):
    original, validating = role == 'original', row['validating']
    counts = [8, 9, 9, 9] if original else [8, 16, 16, 16]
    if not validating:
        counts = [1, 2, 2, 2]
    require(len(row['replies']) == 4, 'source-zero workload phase missing')
    for index, (reply, step) in enumerate(zip(row['replies'], spec['steps'], strict=True)):
        ecs = dict(address=step['address'], source=step['source'], scope=step['peer_scope'])
        if index == 2:
            ecs = None if original else dict(address=step['address'], source=0, scope=0)
        expected = dict(phase=step['id'], id=spec['first_id'] + index, source=step['client_bind'], rcode=0,
                        ad=validating, cd=False, do=validating or not original, ecs=ecs, peer_queries=counts[index],
                        query_sha256=hashlib.sha256(query_wire(spec, step, index, legacy)).hexdigest())
        require(same_record({key: value for key, value in reply.items() if key not in ('answers', 'reply_sha256')}, expected) and
                digest(reply['reply_sha256']), 'source-zero client flags, echo, disclosure, work or input differs')
        address = '192.0.2.10' if index == 0 or index == 2 and original else '192.0.2.20'
        answers = [dict(name=spec['name'], type='A', address=address)]
        if validating:
            answers.append(dict(name=spec['name'], type='RRSIG', covered='A', algorithm=15, independently_valid=True))
        require(same_record([{key: value for key, value in rr.items() if key != 'ttl'} for rr in reply['answers']], answers) and
                all(type(rr['ttl']) is int and 115 <= rr['ttl'] <= 120 for rr in reply['answers']),
                'source-zero selected RRset, signature or TTL differs')


def validate_queries(row, spec, role):
    expected = Counter({(spec['name'], 'A'): 2})
    if row['validating']:
        expected.update({key: 1 if role == 'original' else 2 for key in CHAIN})
    require(Counter((query['name'], query['type']) for query in row['queries']) == expected,
            'source-zero leaf or authenticated-chain work differs')
    leaf = [query for query in row['queries'] if query['type'] == 'A']
    subnets = [dict(address=step['address'], source=step['source'], scope=0) for step in spec['steps'][:2]]
    if role == 'original':
        subnets[0] = None
    require(same_record([query['ecs'] for query in leaf], subnets), 'source-zero upstream ECS presence, prefix or family differs')
    for query in row['queries']:
        require(query['source'] == '127.0.0.1' and query['rd'] is True and query['cd'] is row['validating'] and
                query['do'] is (row['validating'] or role != 'original') and
                all(digest(query[key]) for key in ('query_sha256', 'reply_sha256')),
                'source-zero peer flags, source or packet binding differs')
        options = [dict(code=5, data='080a0d0e0f')] if role != 'original' and row['validating'] else []
        if query['ecs'] is not None:
            subnet = query['ecs']
            address = ipaddress.ip_address(subnet['address'])
            data = struct.pack('!HBB', 1 if address.version == 4 else 2, subnet['source'], 0)
            data += address.packed[:(subnet['source'] + 7) // 8]
            options.append(dict(code=8, data=data.hex()))
        require(same_record(query['options'], options), 'source-zero upstream option bytes or address-bit disclosure differs')


def validate_original_cache(row):
    require(len(row['retained']) == 4, 'source-zero original direct observation missing')
    global_scope = '0.0.0.0/0' if row['family'] == 4 else '::/0'
    for index, records in enumerate(row['retained']):
        expected = Counter({(None, '192.0.2.10'): 1})
        if index:
            expected[global_scope, '192.0.2.20'] = 1
        require(Counter((r['scope'], r['address']) for r in records if r['type'] == 'A') == expected and
                Counter(r['type'] for r in records if r['type'] != 'A') ==
                Counter(['DNSKEY', 'DS'] if row['validating'] else []), 'source-zero original coexistence or trust state differs')
        for record in records:
            require(record['proof'] == ('Secure' if row['validating'] else 'Disabled') and
                    record['expired'] is record['stale'] is False and
                    record['special'] is record['special_rcode'] is record['soa_ttl'] is record['soa_minimum'] is None and
                    record['original_ttl'] == (120 if record['type'] == 'A' else 60) and type(record['ttl']) is int and
                    record['original_ttl'] - 5 <= record['ttl'] <= record['original_ttl'] and
                    (record['type'] == 'A' or record['scope'] is record['address'] is None),
                    'source-zero original proof, lifetime or retained class differs')


def validate_cache(row, spec, position):
    snapshots = row['snapshots']
    validate_snapshots(snapshots)
    require([snapshot['event'] for snapshot in snapshots] == ['publish', 'publish', 'warm', 'warm'],
            'source-zero native publication or warm selection missing')
    zero = '0.0.0.0/0' if row['family'] == 4 else '::/0'
    width = 32 if row['family'] == 4 else 128
    for index, snapshot in enumerate(snapshots):
        step = spec['steps'][index]
        lookup = step['address'] + '/' + str(step['source'])
        require(snapshot['pid'] == row['process'] and snapshot['route'] == route_index(position) and snapshot['generation'] == 0 and
                snapshot['name'] == spec['name'] and snapshot['ecs'] == lookup and snapshot['client_source'] == step['source'] and
                snapshot['need_signatures'] is True and snapshot['unchecked'] is snapshot['request_in_flight'] is snapshot['truncated'] is False and
                snapshot['failure_count'] == snapshot['flight_count'] == 0 and
                snapshot['entry_count'] == snapshot['scope_count'] == (1 if index == 0 else 2),
                'source-zero native lookup, scope index or work accounting differs')
        require(Counter(entry['scope_use'] for entry in snapshot['entries']) ==
                Counter(['ExactSource(0)'] if index == 0 else ['ExactSource(0)', 'Covering']),
                'source-zero native special and covering entries collided')
        for entry in snapshot['entries']:
            special = entry['scope_use'] == 'ExactSource(0)'
            require(entry['route'] == route_index(position) and entry['generation'] == 0 and entry['name'] == spec['name'] and
                    entry['ecs'] == (zero if special else spec['steps'][1]['address'] + '/' + str(spec['steps'][1]['source'])) and
                    entry['network'] == zero and entry['client_source'] == (0 if special else spec['steps'][1]['source']) and
                    entry['answer_scope'] == f'Some(Reported({width if special else 0}))' and
                    entry['validating'] is row['validating'] and
                    entry['fresh'] is entry['eligible'] is entry['positive'] is entry['need_signatures'] is
                    entry['signatures_requested'] is entry['stale_allowed'] is True and
                    entry['unchecked'] is entry['retry'] is entry['negative_with_soa'] is False and
                    type(entry['ttl']) is int and 115 <= entry['ttl'] <= 120 and
                    entry['selected'] is (None if index < 2 else not special),
                    'source-zero retained object, source, proof or actual selection differs')
        if index >= 2:
            require(snapshot['cached'] is True and snapshot['bytes'] == snapshots[1]['bytes'],
                    'source-zero warm read changed reservation or missed cache')


def validate(record, role, position, *, require_current=True):
    spec = load_spec()
    assemblies = validate_identity(record, role, position, spec, source_paths, runner_source, INPUT, require_current=require_current)
    rows = record['results']
    require([(r['transport'], r['family'], r['validating'], r['kind'], r['repeat']) for r in rows] == list(profiles(spec, position)),
            'source-zero route profiles, validation or repeats missing')
    ids = {row['process'] for row in rows}
    require(len(ids) == len(rows) and all(type(pid) is int and pid > 0 for pid in ids), 'source-zero process reused')
    require(len({row['anchor_sha256'] for row in rows}) == len(rows), 'source-zero generated anchor reused')
    certificates = [row['certificate_sha256'] for row in rows if row['transport'] in ('dot', 'doh')]
    require(len(set(certificates)) == len(certificates), 'source-zero generated certificate reused')
    for row in rows:
        recipe = workload(spec, row['family'], row['kind'], position == 'legacy')
        validate_row_identity(row, assemblies)
        validate_replies(row, recipe, role, position == 'legacy')
        validate_queries(row, recipe, role)
        validate_controls(row, recipe, role, position)
        connections(row['connections'], row['encrypted_exchanges'], row['queries'], row['transport'])
        require(len(row['connections']) == (0 if row['transport'] == 'udp' else 1 if role == 'original' else 2),
                'source-zero connection count differs')
        if role == 'original':
            require(row['snapshots'] == [], 'source-zero original substituted native state')
            validate_original_cache(row)
        else:
            require(row['retained'] == [], 'source-zero native substituted original state')
            if role == 'observer':
                validate_cache(row, recipe, position)
            else:
                require(row['snapshots'] == [], 'source-zero stock emitted observer state')
    return ids


def comparison(records):
    def typed(reply):
        return {key: ([{k: v for k, v in rr.items() if k != 'ttl'} for rr in value] if key == 'answers' else value)
                for key, value in reply.items() if key != 'reply_sha256'}

    differences = Counter()
    for position in POSITIONS:
        for original, stock, observer in zip(*(records[role, position]['results'] for role in ('original', 'stock', 'observer')), strict=True):
            for left, right, observed in zip(original['replies'], stock['replies'], observer['replies'], strict=True):
                for field in ('ad', 'do', 'ecs', 'peer_queries'):
                    differences[field] += int(left[field] != right[field])
                differences['address'] += int(left['answers'][0]['address'] != right['answers'][0]['address'])
                require(typed(right) == typed(observed) and
                        all(abs(a['ttl'] - b['ttl']) <= 1 for a, b in zip(right['answers'], observed['answers'], strict=True)),
                        'source-zero observer changed client results or peer work')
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
    paths = evidence_paths(folder)
    digest = hashlib.sha256()
    for path in paths:
        checksum = hashlib.sha256(path.read_bytes()).hexdigest()
        digest.update(f'{checksum}  {path.relative_to(ROOT).as_posix()}\n'.encode())
    require(digest.hexdigest() == GROUP_SHA,
            'source-zero ECS route chronology changed. Review the evidence before updating its digest.')
    records, ids = validated_routes(folder, RUST_SHA, validate, require_current=require_current,
                                    current=RUST_CURRENT)
    if require_current:
        for role in ('stock', 'observer'):
            for position in POSITIONS:
                direct = json.loads((folder / f'{role}-{position}.json').read_bytes())
                require(records[role, position] == direct,
                        'source-zero direct and compressed current reports differ')
    require(compare_parent(records['original', 'legacy']) == json.loads((folder / 'parent-comparison.json').read_bytes()),
            'source-zero common original comparison differs')
    require(comparison(records) == json.loads((folder / 'comparison.json').read_bytes()), 'source-zero comparison differs')
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'source-zero route trials, parent controls and actual cache selections verified.')
