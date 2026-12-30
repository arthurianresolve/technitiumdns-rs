"""Verify held cold requests, publication order and actual overlap selection."""

from collections import Counter
import hashlib
import json

from broad_first_case import INPUT, ROOT, load_spec, parent_for, profiles, query_wire, runner_source, source_paths, workload
from broad_first_order import validate_orders
from compare_resolver_validation import same_record
from encrypted_zero_denial_case import route_index
from observe_s05_cache import validate_snapshots
from replay_resolver_service import require
from ecs_route_reports import paired_witnesses, validated_routes
from reviewed_evidence import verify_group
from verify_checked_ecs_routes import connections
from verify_exact_overlap import network, validate_original_cache, validate_queries
from verify_short_source_ecs import validate_controls, validate_identity, validate_row_identity
from verify_signed_zero_denial import digest


FOLDER = ROOT / 'evidence/s05/broad-first-routes'
RUST_SHA = {
    '608c18b5': 'f42027d2ef736556f32e8268a9c762cb19a541db666e0295def49c1c8487b746',
    'd91aae8d': 'b1ffb2732866410659f1d0b476688c068abd24d35c3e38e4c54b1d2450d36aaa',
    'a7330b6f': '8933483199b42ac26f8b892defb621b40dbce2250193e567d48989616086aa15',
    '0ffdc971': 'a4b91622c01134afd3c40b4621ed51e819e797c9864f37cc31e2692ab92b3c56',
    'b142287c': '0a141d0825f611c529b02f8d8854abb37410211732f3a49debd76f63c871ccf6',
    'ee75756b': '1299261a0ce1e293a9a3a59c2827dff70ff82e1095e7b09b3aff62f0e63ad0f2',
}
WITNESS_SHA = {
    '608c18b5': 'c0eaf3e8c38e42b7a6ef1a53aacba7d5cb7da17e19eec9c9b1831875dd648e58',
    'd91aae8d': 'f90702948a24e14dfc2ed4b19bcea4dd5723178231879562ac84f981459a1cf2',
    'a7330b6f': '4670a7327911a12b9eb8286d8c68e66a2c42f4451d997a3e14ca6fca10f77b8e',
    '0ffdc971': 'c45525f7b75a98e66db160b914b2adcf465ef471223b56688e52bc4dca95cc50',
    'b142287c': '682bbc41a68dfd0fc9d75adcc216d65a89386997e5f2c6da8b1cca5d76831570',
    'ee75756b': 'da51b0d3b32befc8f8cb576d4a7371fb5220cd253503bf91a59f9632c4dcc918',
}
GROUP_SHA = '97399733f3a39b9d432b491ae1cf48c2850dd50c89ee427329224a6aad4e3e09'


def selected_index(index, role):
    return 1 if index == 1 or index == 2 and role != 'original' else 0


def validate_replies(row, spec, role):
    require(len(row['replies']) == len(spec['steps']), 'broad-first client phase missing')
    first = 8 if row['validating'] else 1
    last = first + (8 if row['validating'] and role != 'original' else 1)
    for index, (reply, step) in enumerate(zip(row['replies'], spec['steps'], strict=True)):
        selected = spec['steps'][selected_index(index, role)]
        do = step.get('want_do', spec['want_do'])
        ad = row['validating'] and ((do or index < 2) if role == 'original' else (do or step.get('request_ad', False)))
        expected = dict(phase=step['id'], id=spec['first_id'] + index, source=step['client_bind'], rcode=0,
                        ad=ad, cd=False, do=do and (row['validating'] or role != 'original'),
                        ecs=dict(address=step['address'], source=step['source'], scope=selected['peer_scope']),
                        peer_queries=first if index == 0 else last,
                        peer_arrivals=first + 1 if index == 0 else last,
                        query_sha256=hashlib.sha256(query_wire(spec, step, index)).hexdigest())
        require(same_record({k: v for k, v in reply.items() if k not in ('answers', 'reply_sha256')}, expected) and
                digest(reply['reply_sha256']), 'broad-first client flags, selection, scope, arrivals or completed work differs')
        answers = [dict(name=spec['name'], type='A', address=selected['peer_answer'])]
        if row['validating'] and do:
            answers.append(dict(name=spec['name'], type='RRSIG', covered='A', algorithm=15, independently_valid=True))
        require(same_record([{k: v for k, v in rr.items() if k != 'ttl'} for rr in reply['answers']], answers) and
                all(type(rr['ttl']) is int and spec['ttl'] - 5 <= rr['ttl'] <= spec['ttl'] for rr in reply['answers']),
                'broad-first answer, proof visibility or lifetime differs')


def validate_cache(row, spec, position):
    snapshots = row['snapshots']
    validate_snapshots(snapshots)
    require(len(snapshots) == len(spec['steps']), 'broad-first native snapshots missing')
    previous = {}
    for index, (snapshot, step) in enumerate(zip(snapshots, spec['steps'], strict=True)):
        warm = index >= 2
        admitted = [0] if index == 0 else [0, 1]
        require(snapshot['event'] == ('warm' if warm else 'publish') and snapshot['pid'] == row['process'] and
                snapshot['route'] == route_index(position) and snapshot['generation'] == 0 and snapshot['name'] == spec['name'] and
                snapshot['ecs'] == network(step['address'], step['source']) and snapshot['client_source'] == step['source'] and
                snapshot['need_signatures'] is True and snapshot['unchecked'] is snapshot['request_in_flight'] is snapshot['truncated'] is False and
                snapshot['failure_count'] == 0 and snapshot['flight_count'] == int(index == 0) and
                snapshot['entry_count'] == snapshot['scope_count'] == len(admitted),
                'broad-first publication order, pending flight, lookup or scope index differs')
        expected = {network(spec['steps'][i]['address'], spec['steps'][i]['source']):
                    (network(spec['steps'][i]['address'], spec['steps'][i]['peer_scope']), spec['steps'][i]['peer_scope'], i)
                    for i in admitted}
        require(Counter(e['ecs'] for e in snapshot['entries']) == Counter({key: 1 for key in expected}),
                'broad-first retained broad/narrow source keys differ')
        for entry in snapshot['entries']:
            subnet, report, fill_index = expected[entry['ecs']]
            selected = fill_index == selected_index(index, 'observer')
            require(entry['route'] == route_index(position) and entry['generation'] == 0 and entry['name'] == spec['name'] and
                    entry['network'] == subnet and entry['client_source'] == step['source'] and entry['scope_use'] == 'Covering' and
                    entry['answer_scope'] == f'Some(Reported({report}))' and entry['validating'] is row['validating'] and
                    entry['ttl'] == spec['ttl'] and
                    entry['fresh'] is entry['eligible'] is entry['positive'] is entry['need_signatures'] is
                    entry['signatures_requested'] is entry['stale_allowed'] is True and
                    entry['unchecked'] is entry['retry'] is entry['negative_with_soa'] is False and
                    entry['selected'] is (selected if warm else None) and
                    (entry['ecs'] not in previous or entry['charge'] == previous[entry['ecs']]),
                    'broad-first actual selection, retained metadata or reservation differs')
            previous[entry['ecs']] = entry['charge']
        if warm:
            require(snapshot['cached'] is True and snapshot['bytes'] == snapshots[1]['bytes'],
                    'broad-first warm read missed cache or changed charges')


def validate(record, role, position, *, require_current=True):
    spec = load_spec()
    assemblies = validate_identity(record, role, position, spec, source_paths, runner_source, INPUT, require_current=require_current)
    rows = record['results']
    require([(r['transport'], r['family'], r['validating'], r['kind'], r['repeat']) for r in rows] == list(profiles(spec, position)),
            'broad-first route, family, query form, validation or repeat missing')
    ids = {r['process'] for r in rows}
    require(len(ids) == len(rows) and all(type(pid) is int and pid > 0 for pid in ids), 'broad-first process reused')
    require(len({r['anchor_sha256'] for r in rows}) == len(rows), 'broad-first anchor reused')
    certificates = [r['certificate_sha256'] for r in rows if r['transport'] in ('dot', 'doh')]
    require(len(set(certificates)) == len(certificates), 'broad-first certificate reused')
    for row in rows:
        recipe = workload(spec, row['family'], row['kind'], position == 'legacy')
        validate_row_identity(row, assemblies)
        validate_replies(row, recipe, role)
        validate_queries(row, recipe, role)
        validate_controls(row, recipe, role, position)
        connections(row['connections'], row['encrypted_exchanges'], row['queries'], row['transport'])
        require(len(row['connections']) == (0 if row['transport'] == 'udp' else 1 if role == 'original' else 2),
                'broad-first selected-upstream session count differs')
        if role == 'original':
            require(row['snapshots'] == [], 'broad-first original substituted native state')
            validate_original_cache(row, recipe)
        else:
            require(row['retained'] == [], 'broad-first native substituted original state')
            if role == 'observer':
                validate_cache(row, recipe, position)
            else:
                require(row['snapshots'] == [], 'broad-first stock emitted observer state')
    return ids


def compare_parents(record):
    validate(record, 'original', 'legacy')
    count = 0
    for row in record['results']:
        _, parent = parent_for(load_spec(), row['family'])
        for index, (reply, frozen) in enumerate(zip(row['replies'], parent['trial']['rows'], strict=True)):
            require(reply['query_sha256'] == hashlib.sha256(bytes.fromhex(frozen['query_hex'])).hexdigest() and
                    reply['reply_sha256'] == hashlib.sha256(bytes.fromhex(frozen['response_hex'])).hexdigest() and
                    reply['peer_queries'] == sum(r['peer_requests'] for r in parent['trial']['rows'][:index + 1]),
                    'broad-first original common client packets or work differ')
            count += 1
        require(Counter((r['scope'], r['address'], r['expired']) for r in row['retained'][-1] if r['type'] == 'A') ==
                Counter((r['scope'], r['address'], r['expired']) for r in parent['trial']['retained']),
                'broad-first original common retained state differs')
    return dict(compared_original_processes=4, compared_client_replies=count, compared_peer_exchanges=8,
                result='exact common client packets; ordered peer packets checked by raw audit; matching final scoped state')


def comparison(records):
    counts = Counter()
    profiles_count = replies = 0
    def typed(reply):
        return {k: ([{x: y for x, y in rr.items() if x != 'ttl'} for rr in v] if k == 'answers' else v)
                for k, v in reply.items() if k != 'reply_sha256'}
    for position in load_spec()['positions']:
        for left, right, observed in zip(*(records[role, position]['results'] for role in ('original', 'stock', 'observer')), strict=True):
            profiles_count += 1
            for a, b, c in zip(left['replies'], right['replies'], observed['replies'], strict=True):
                replies += 1
                for field in ('ad', 'do', 'ecs', 'peer_queries', 'peer_arrivals'):
                    counts[field] += int(a[field] != b[field])
                counts['address'] += int(a['answers'][0]['address'] != b['answers'][0]['address'])
                require(same_record(typed(b), typed(c)) and
                        all(abs(x['ttl'] - y['ttl']) <= 1 for x, y in zip(b['answers'], c['answers'], strict=True)),
                        'broad-first observer changed client results, TTL or work')
    return dict(schema=1, case=load_spec()['case'], schedule=load_spec()['schedule'], compared_profiles=profiles_count,
                compared_replies=replies, differences={k: v for k, v in sorted(counts.items()) if v},
                original_peer_queries=sum(len(r['queries']) for p in load_spec()['positions'] for r in records['original', p]['results']),
                rust_peer_queries=sum(len(r['queries']) for p in load_spec()['positions'] for r in records['stock', p]['results']),
                approval='pending independent review')


def evidence_paths(folder=FOLDER):
    return [folder / 'inputs.json', folder / 'original-legacy.json', folder / 'parent-comparison.json',
            *[folder / f'{role}-{p}.json' for role in ('original', 'stock', 'observer') for p in load_spec()['positions']],
            folder / 'comparison.json', folder / 'publication-order.json']


def verify(folder=FOLDER, *, require_current=True):
    verify_group(ROOT, evidence_paths(folder), GROUP_SHA, 'held broad-first route campaign')
    records, ids = validated_routes(folder, RUST_SHA, validate, require_current=require_current)
    require(compare_parents(records['original', 'legacy']) == json.loads((folder / 'parent-comparison.json').read_bytes()),
            'broad-first common comparison differs')
    require(comparison(records) == json.loads((folder / 'comparison.json').read_bytes()), 'broad-first comparison differs')
    witnesses = paired_witnesses(folder / 'publication-order.json', 'orders', WITNESS_SHA,
                                 require_current=require_current)
    validate_orders(witnesses, records)
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'held broad-first publications and actual overlap selections verified.')
