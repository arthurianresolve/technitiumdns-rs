"""Verify exact-source eligibility, overlap selection and DO/AD request shaping."""

from collections import Counter
import hashlib
import ipaddress
import json
import struct

from check_signed_ecs_overlap import SOURCES
from compare_resolver_validation import same_record
from encrypted_zero_denial_case import route_index
from exact_overlap_case import INPUT, ROOT, load_spec, profiles, query_wire, runner_source, source_paths, workload
from observe_s05_cache import validate_snapshots
from replay_resolver_service import require
from ecs_route_reports import validated_routes
from reviewed_evidence import verify_group
from verify_checked_ecs_routes import CHAIN, connections
from verify_short_source_ecs import validate_controls, validate_identity, validate_row_identity
from verify_signed_zero_denial import digest


FOLDER = ROOT / 'evidence/s05/exact-overlap-routes'
RUST_SHA = {
    '608c18b5': '6fffddb4f9047bba24ee421a4816d82fab4ed6af0c6746342abada55eb139026',
    'd91aae8d': 'b7180baa9023b6e61a0d26bddee0f5145913d5b62a9a5dc917f7ef660c7c4ba4',
    'a7330b6f': '2c3f66e095eed0d67b30d89d237374a9bb905bf943173b18de26993c2f8c31ae',
    '0ffdc971': '151bfd28b9cc89590f884d2e9575750da771a209a16434b4ba7b8d2acd79f76e',
    'b142287c': 'a5391ff27f577623f6a173c15a48a02aa6397590cd1553e45788e68b3269d321',
    'ee75756b': '4d395aba7ba16df1d62c8ebd31a76a1907f28f6b77a8a3c9416fa2dc918db113',
}
GROUP_SHA = 'a9cd51e628e8329014cb0417f0a18c6c6fcd09b0228d383b30d71ce2763774b3'


def network(address, prefix):
    return str(ipaddress.ip_network((address, prefix), strict=False))


def cold_indices(spec, role):
    return (0, 2) if spec['mode'] == 'exact' and role == 'original' else (
        (0, 2, 3) if spec['mode'] == 'exact' else (0, 1))


def selection_indices(spec, role):
    if spec['mode'] == 'exact':
        return [0, 0, 2, 2, 2, 2] if role == 'original' else [0, 0, 2, 3, 3, 3]
    return [0, 1, 1, 1, 1] if role == 'original' else [0, 1, 0, 1, 1]


def validate_replies(row, spec, role):
    cold = cold_indices(spec, role)
    require(len(row['replies']) == len(spec['steps']), 'exact/overlap client phase missing')
    for index, (reply, step) in enumerate(zip(row['replies'], spec['steps'], strict=True)):
        selected = spec['steps'][selection_indices(spec, role)[index]]
        do = step.get('want_do', spec['want_do'])
        if role == 'original':
            ad = row['validating'] and (do or index in cold)
            scope = min(selected['source'], selected['peer_scope']) if index not in cold else selected['peer_scope']
        else:
            ad = row['validating'] and (do or step.get('request_ad', False))
            scope = selected['peer_scope']
        expected = dict(phase=step['id'], id=spec['first_id'] + index, source=step['client_bind'], rcode=0,
                        ad=ad, cd=False, do=do and (row['validating'] or role != 'original'),
                        ecs=dict(address=step['address'], source=step['source'], scope=scope),
                        peer_queries=((8 if row['validating'] else 1) +
                                      (sum(i <= index for i in cold) - 1) *
                                      (8 if row['validating'] and role != 'original' else 1)),
                        query_sha256=hashlib.sha256(query_wire(spec, step, index)).hexdigest())
        require(same_record({k: v for k, v in reply.items() if k not in ('answers', 'reply_sha256')}, expected) and
                digest(reply['reply_sha256']), 'exact/overlap client flags, selection, scope or work differs')
        answers = [dict(name=spec['name'], type='A', address=selected['peer_answer'])]
        if row['validating'] and do:
            answers.append(dict(name=spec['name'], type='RRSIG', covered='A', algorithm=15, independently_valid=True))
        require(same_record([{k: v for k, v in rr.items() if k != 'ttl'} for rr in reply['answers']], answers) and
                all(type(rr['ttl']) is int and spec['ttl'] - 5 <= rr['ttl'] <= spec['ttl'] for rr in reply['answers']),
                'exact/overlap returned data, proof visibility or lifetime differs')


def validate_queries(row, spec, role):
    indices = cold_indices(spec, role)
    expected = Counter({(spec['name'], 'A'): len(indices)})
    if row['validating']:
        expected.update({key: 1 if role == 'original' else len(indices) for key in CHAIN})
    require(Counter((q['name'], q['type']) for q in row['queries']) == expected,
            'exact/overlap leaf or chain work differs')
    prefixes = [network(spec['steps'][i]['address'], min(spec['steps'][i]['source'], spec['maximum'])) for i in indices]
    actual = [None if q['ecs'] is None else network(q['ecs']['address'], q['ecs']['source'])
              for q in row['queries'] if q['type'] == 'A']
    require(actual == prefixes, 'exact/overlap actual upstream prefix order differs')
    for query in row['queries']:
        require(query['source'] == '127.0.0.1' and query['rd'] is True and query['cd'] is row['validating'] and
                query['do'] is (row['validating'] or role != 'original') and
                all(digest(query[k]) for k in ('query_sha256', 'reply_sha256')),
                'exact/overlap upstream flags, source or packet binding differs')
        options = [dict(code=5, data='080a0d0e0f')] if role != 'original' and row['validating'] else []
        if query['type'] != 'A':
            require(query['ecs'] is None, 'exact/overlap trust request disclosed ECS')
        else:
            subnet = query['ecs']
            address = ipaddress.ip_address(subnet['address'])
            data = struct.pack('!HBB', 1 if address.version == 4 else 2, subnet['source'], 0)
            data += address.packed[:(subnet['source'] + 7) // 8]
            require(subnet['scope'] == 0, 'exact/overlap outgoing ECS has a response scope')
            options.append(dict(code=8, data=data.hex()))
        require(same_record(query['options'], options), 'exact/overlap actual upstream options differ')


def validate_original_cache(row, spec):
    cold = cold_indices(spec, 'original')
    require(len(row['retained']) == len(spec['steps']), 'exact/overlap original state missing')
    for index, records in enumerate(row['retained']):
        expected = Counter((network(spec['steps'][i]['address'], min(spec['steps'][i]['source'], spec['steps'][i]['peer_scope'])),
                            spec['steps'][i]['peer_answer']) for i in cold if i <= index)
        require(Counter((r['scope'], r['address']) for r in records if r['type'] == 'A') == expected and
                Counter(r['type'] for r in records if r['type'] != 'A') == Counter(['DNSKEY', 'DS'] if row['validating'] else []),
                'exact/overlap original retained scopes or trust objects differ')
        for record in records:
            ttl = spec['ttl'] if record['type'] == 'A' else 60
            require(record['original_ttl'] == ttl and type(record['ttl']) is int and ttl - 5 <= record['ttl'] <= ttl and
                    record['expired'] is record['stale'] is False and
                    record['proof'] == ('Secure' if row['validating'] else 'Disabled') and
                    record['special'] is record['special_rcode'] is record['soa_ttl'] is record['soa_minimum'] is None and
                    (record['type'] == 'A' or record['scope'] is record['address'] is None),
                    'exact/overlap original proof, lifetime or object class differs')


def validate_cache(row, spec, position):
    snapshots = row['snapshots']
    validate_snapshots(snapshots)
    cold = cold_indices(spec, 'observer')
    require(len(snapshots) == len(spec['steps']), 'exact/overlap native snapshot missing')
    previous = {}
    for index, (snapshot, step) in enumerate(zip(snapshots, spec['steps'], strict=True)):
        admitted = [i for i in cold if i <= index]
        warm = index not in cold
        lookup = network(step['address'], min(step['source'], spec['maximum']))
        require(snapshot['event'] == ('warm' if warm else 'publish') and snapshot['pid'] == row['process'] and
                snapshot['route'] == route_index(position) and snapshot['generation'] == 0 and snapshot['name'] == spec['name'] and
                snapshot['ecs'] == lookup and snapshot['client_source'] == step['source'] and
                snapshot['need_signatures'] is True and snapshot['unchecked'] is snapshot['request_in_flight'] is snapshot['truncated'] is False and
                snapshot['failure_count'] == snapshot['flight_count'] == 0 and
                snapshot['entry_count'] == snapshot['scope_count'] == len(admitted),
                'exact/overlap native lookup, partition, source or work state differs')
        expected = {}
        for i in admitted:
            fill = spec['steps'][i]
            source = min(fill['source'], spec['maximum'])
            key = network(fill['address'], source), fill['source']
            expected[key] = (network(fill['address'], min(source, fill['peer_scope'])),
                             'Covering' if fill['peer_scope'] <= source else f'ExactSource({source})',
                             fill['peer_scope'], i)
        require(Counter((e['ecs'], e['client_source']) for e in snapshot['entries']) == Counter({key: 1 for key in expected}),
                'exact/overlap native exact, shorter or covering key missing')
        for entry in snapshot['entries']:
            key = entry['ecs'], entry['client_source']
            subnet, use, report, fill_index = expected[key]
            selected = fill_index == selection_indices(spec, 'observer')[index]
            require(entry['route'] == route_index(position) and entry['generation'] == 0 and entry['name'] == spec['name'] and
                    entry['network'] == subnet and entry['scope_use'] == use and entry['answer_scope'] == f'Some(Reported({report}))' and
                    entry['validating'] is row['validating'] and entry['ttl'] == spec['ttl'] and
                    entry['fresh'] is entry['eligible'] is entry['positive'] is entry['need_signatures'] is
                    entry['signatures_requested'] is entry['stale_allowed'] is True and
                    entry['unchecked'] is entry['retry'] is entry['negative_with_soa'] is False and
                    entry['selected'] is (selected if warm else None) and
                    (key not in previous or entry['charge'] == previous[key]),
                    'exact/overlap retained provenance, actual selection or reservation differs')
            previous[key] = entry['charge']
        if warm:
            require(snapshot['cached'] is True and snapshot['bytes'] == snapshots[index - 1]['bytes'],
                    'exact/overlap warm read missed cache or changed charges')


def validate(record, role, position, *, require_current=True):
    spec = load_spec()
    assemblies = validate_identity(record, role, position, spec, source_paths, runner_source, INPUT, require_current=require_current)
    rows = record['results']
    require([(r['transport'], r['family'], r['validating'], r['kind'], r['repeat']) for r in rows] == list(profiles(spec, position)),
            'exact/overlap query-form, family, route, validation or repeat missing')
    ids = {r['process'] for r in rows}
    require(len(ids) == len(rows) and all(type(pid) is int and pid > 0 for pid in ids), 'exact/overlap process reused')
    require(len({r['anchor_sha256'] for r in rows}) == len(rows), 'exact/overlap anchor reused')
    certificates = [r['certificate_sha256'] for r in rows if r['transport'] in ('dot', 'doh')]
    require(len(set(certificates)) == len(certificates), 'exact/overlap certificate reused')
    profiles_seen = {(row['family'], row['kind']) for row in rows}
    recipes = {key: workload(spec, *key, position == 'legacy') for key in profiles_seen}
    for row in rows:
        recipe = recipes[row['family'], row['kind']]
        validate_row_identity(row, assemblies)
        validate_replies(row, recipe, role)
        validate_queries(row, recipe, role)
        validate_controls(row, recipe, role, position)
        connections(row['connections'], row['encrypted_exchanges'], row['queries'], row['transport'])
        require(len(row['connections']) == (0 if row['transport'] == 'udp' else 1 if role == 'original' else len(cold_indices(recipe, role))),
                'exact/overlap selected-upstream session count differs')
        if role == 'original':
            require(row['snapshots'] == [], 'exact/overlap original substituted native state')
            validate_original_cache(row, recipe)
        else:
            require(row['retained'] == [], 'exact/overlap native substituted original state')
            if role == 'observer':
                validate_cache(row, recipe, position)
            else:
                require(row['snapshots'] == [], 'exact/overlap stock emitted observer state')
    return ids


def compare_parents(record):
    validate(record, 'original', 'legacy')
    spec = load_spec()
    exact = json.loads((ROOT / spec['parents']['exact']['reference']).read_bytes())
    overlap = json.loads((ROOT / spec['parents']['overlap']['reference']).read_bytes())
    wire_count = typed_count = 0
    for row in record['results']:
        if row['kind'] == 'parent-overlap-wire':
            for new, old in zip(row['replies'], overlap['trial']['rows'], strict=True):
                require(new['query_sha256'] == hashlib.sha256(bytes.fromhex(old['query_hex'])).hexdigest() and
                        new['reply_sha256'] == hashlib.sha256(bytes.fromhex(old['response_hex'])).hexdigest(),
                        'exact/overlap original wire parent client bytes differ')
                wire_count += 1
            require(Counter((r['scope'], r['address'], r['expired']) for r in row['retained'][-1] if r['type'] == 'A') ==
                    Counter((r['scope'], r['address'], r['expired']) for r in overlap['trial']['retained']),
                    'exact/overlap original wire parent retained state differs')
            continue
        trials = [t for t in exact['trials'] if t['schedule'] == 'exact' and t['family'] == row['family'] and t['transport'] == row['transport']]
        parent = trials[spec['repeats'].index(row['repeat'])]
        view = int(row['kind'][-1])
        baseline = [r for r in parent['rows'] if r['view'] == view]
        source = SOURCES[view]
        expected_assemblies = {r['identity'].split(', ', 1)[0]: r['sha256'] for r in parent['identities'][view]['assemblies']}
        require(row['loaded_assemblies'] == expected_assemblies, 'exact parent loaded assemblies differ')
        recipe = workload(spec, row['family'], row['kind'], True)
        for new, old, retained, step in zip(row['replies'], baseline, row['retained'], recipe['steps'], strict=True):
            require(old['request'] == dict(address=step['address'], source=step['source']) and
                    new['phase'] == old['phase'] and new['answers'][0]['address'] == old['address'] and
                    new['ad'] is old['ad'] and new['rcode'] == old['rcode'] and new['ecs'] == old['ecs'] and
                    abs(new['answers'][0]['ttl'] - old['ttl']) <= 2 and
                    new['peer_queries'] == sum(q['source'] == source for q in parent['queries'][:old['peer_queries']]),
                    'exact original typed parent reply or per-process work differs')
            require(Counter((r['scope'], r['address'], r['proof'], r['expired']) for r in retained if r['type'] == 'A') ==
                    Counter((r['scope'], r['address'], r['proof'], r['expired']) for r in old['retained']),
                    'exact original typed parent retained state differs')
            prior_ttls = {r['address']: r['ttl'] for r in old['retained']}
            require(all(abs(r['ttl'] - prior_ttls[r['address']]) <= 2 for r in retained if r['type'] == 'A'),
                    'exact original typed parent retained lifetime differs')
            typed_count += 1
        def typed(query):
            return {k: v for k, v in query.items() if k not in ('source', 'transport')}
        actual = [dict(name=q['name'], type=q['type'], ecs=None if q['ecs'] is None else network(q['ecs']['address'], q['ecs']['source']),
                       rd=q['rd'], cd=q['cd'], do=q['do']) for q in row['queries']]
        require(actual == [typed(q) for q in parent['queries'] if q['source'] == source], 'exact original typed parent peer order differs')
    return dict(compared_original_processes=18, exact_typed_replies=typed_count, overlap_wire_replies=wire_count,
                exact_parent='typed observations only; no historical client wire hashes',
                overlap_parent='exact client packets; peer packets audited separately',
                result='matched independent common observations')


def comparison(records):
    counts = Counter()
    profiles_count = 0
    replies = 0
    for position in load_spec()['positions']:
        for left, right, observed in zip(*(records[role, position]['results'] for role in ('original', 'stock', 'observer')), strict=True):
            profiles_count += 1
            for a, b, c in zip(left['replies'], right['replies'], observed['replies'], strict=True):
                replies += 1
                for field in ('ad', 'do', 'ecs', 'peer_queries'):
                    counts[field] += int(a[field] != b[field])
                counts['address'] += int(a['answers'][0]['address'] != b['answers'][0]['address'])
                def typed(reply):
                    return {k: ([{x: y for x, y in rr.items() if x != 'ttl'} for rr in v] if k == 'answers' else v)
                            for k, v in reply.items() if k != 'reply_sha256'}
                require(same_record(typed(b), typed(c)) and
                        all(abs(x['ttl'] - y['ttl']) <= 1 for x, y in zip(b['answers'], c['answers'], strict=True)),
                        'exact/overlap observer changed client results, TTL or work')
    return dict(schema=1, case=load_spec()['case'], schedule=load_spec()['schedule'], compared_profiles=profiles_count,
                compared_replies=replies, differences={k: v for k, v in sorted(counts.items()) if v},
                original_peer_queries=sum(len(r['queries']) for p in load_spec()['positions'] for r in records['original', p]['results']),
                rust_peer_queries=sum(len(r['queries']) for p in load_spec()['positions'] for r in records['stock', p]['results']),
                approval='pending independent review')


def evidence_paths(folder=FOLDER):
    return [folder / 'inputs.json', folder / 'original-legacy.json', folder / 'parent-comparison.json',
            *[folder / f'{role}-{p}.json' for role in ('original', 'stock', 'observer') for p in load_spec()['positions']],
            folder / 'comparison.json']


def verify(folder=FOLDER, *, require_current=True):
    verify_group(ROOT, evidence_paths(folder), GROUP_SHA, 'exact/overlap query-form route campaign')
    records, ids = validated_routes(folder, RUST_SHA, validate, require_current=require_current)
    require(compare_parents(records['original', 'legacy']) == json.loads((folder / 'parent-comparison.json').read_bytes()),
            'exact/overlap common comparison differs')
    require(comparison(records) == json.loads((folder / 'comparison.json').read_bytes()), 'exact/overlap comparison differs')
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'exact-source, overlap and DO/AD request-form trials verified.')
