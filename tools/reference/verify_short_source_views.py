"""Verify view isolation independently of public ECS coverage and stale refresh."""

from collections import Counter
import hashlib
import ipaddress
import json

from compare_resolver_validation import same_record
from encrypted_zero_denial_case import route_index
from observe_s05_cache import validate_snapshots
from replay_resolver_service import require
from ecs_capture_slot import ecs_slot
from ecs_route_reports import paired_comparison, validated_routes
from reviewed_evidence import verify_group
from short_source_views_case import ROOT, INPUT, app_identity, load_spec, profiles, runner_source, source_paths, workload
from verify_checked_ecs_routes import CHAIN, connections
from verify_short_source_ecs import query_wire, validate as validate_parent
from verify_short_source_ecs import validate_controls, validate_identity, validate_row_identity
from verify_signed_zero_denial import digest


FOLDER = ROOT / 'evidence/s05/short-source-views'
RUST_SHA = {
    '608c18b5': '23b3896518720740f882390d16de52025111ba802e1453edd027e12070471cc8',
    'd91aae8d': '94dbbdb1885d1778d812c5a6cd63068323147eb9a8443db0ee565a4b8484b9f5',
    'a7330b6f': '067838fe0af1b1b2929b9f82da1d4f31369be2471073d165c7348edba4fc7527',
    '0ffdc971': 'f8cf66b3ab290c0e54af6e8f7c624351c77ab29f921977d82991f31884bd5732',
    'b142287c': '35aab20b9f28116b2cd9b945be2bde9c3203c0dd9f479fa2b91cbf6d05494901',
    'ee75756b': 'b1fceaf3220c4e9ec6f9fc41d98e6701f449f18208128fbe7d0d259d32baa287',
}
COMPARISON_SHA = {
    '608c18b5': '19c6bb8cdb46d6109d66b24417db55b0a8af6674775828378eaa0db70de1e7f3',
    'd91aae8d': '19c6bb8cdb46d6109d66b24417db55b0a8af6674775828378eaa0db70de1e7f3',
    'a7330b6f': '19c6bb8cdb46d6109d66b24417db55b0a8af6674775828378eaa0db70de1e7f3',
    '0ffdc971': '36f8ef9896287c321d5f9d7f59632e87a44cc16d9d7954c23c21475e4869ce36',
    'b142287c': '36f8ef9896287c321d5f9d7f59632e87a44cc16d9d7954c23c21475e4869ce36',
    'ee75756b': '36f8ef9896287c321d5f9d7f59632e87a44cc16d9d7954c23c21475e4869ce36',
}
GROUP_SHA = '92acd96b36fd2632c595044786b9ec12acc5b79d79d0e3faf727c18b9d93160c'


def validate_replies(row, spec, role):
    original, expired = role == 'original', row['kind'] == 'expired'
    first = 8 if row['validating'] else 1
    second = first + (1 if original or not row['validating'] else 8)
    final = second + (1 if original or not row['validating'] else 8) if expired else second
    require(len(row['replies']) == 5, 'view transition reply missing')
    narrow, marker = spec['steps'][0]['source'], 32 if row['family'] == 4 else 128
    for index, (reply, step) in enumerate(zip(row['replies'], spec['steps'], strict=True)):
        stale = expired and index == 2
        count = first if index == 0 else second if index == 1 or not expired else second + 1 if stale else final
        completed = second if stale else count
        expected = dict(phase=step['id'], id=spec['first_id'] + index, source=step['client_bind'], rcode=0,
                        ad=row['validating'], cd=False, do=row['validating'] or not original,
                        peer_queries=count, peer_completed_exchanges=completed,
                        query_sha256=hashlib.sha256(query_wire(spec, step, index, False)).hexdigest())
        if stale:
            expected['ede'] = [dict(code=3, text='lab.example.com ' + ('RRSIG' if row['validating'] else 'A') + ' IN')]
        require(same_record({key: value for key, value in reply.items() if key not in ('answers', 'reply_sha256', 'ecs', 'held')}, expected)
                and digest(reply['reply_sha256']), 'view reply flags, source, diagnostics or arrival/completion counts differ')
        if original:
            # The initial validated reply can be rendered by the private cache
            # path before delivery. Preserve the observed scope, not a
            # rewritten scope-zero value, and audit the raw bytes separately.
            scopes = (0, marker) if index == 0 and row['validating'] else (0,) if index < 2 else (marker,)
        elif spec.get('omit_peer_ecs', False):
            scopes = (0,)
        else:
            scopes = (narrow,) if index == 0 or index in (2, 4) and not expired or stale else (0,)
        require(reply['ecs'] in [dict(address=step['address'], source=step['source'], scope=value) for value in scopes],
                'view reply lost public ECS fields or has an unsupported private marker')
        address = '192.0.2.24' if index in (1, 3) else '192.0.2.99' if expired and index == 4 else '192.0.2.25'
        answers = [dict(name=spec['name'], type='A', address=address)]
        if row['validating']:
            answers.append(dict(name=spec['name'], type='RRSIG', covered='A', algorithm=15, independently_valid=True))
        require(same_record([{key: value for key, value in answer.items() if key != 'ttl'} for answer in reply['answers']], answers),
                'view selected another view\'s data or lost its independent signature')
        lifetime = 1 if expired and index == 0 else 30 if stale else 90 if expired and index == 4 else 120
        minimum = lifetime if index < 3 else lifetime - 5
        require(all(type(answer['ttl']) is int and minimum <= answer['ttl'] <= lifetime for answer in reply['answers']),
                'view TTL exceeds the declared observation interval')
        if not stale:
            require('held' not in reply, 'view held witness attached to the wrong phase')
            continue
        witness = reply.get('held')
        require(type(witness) is dict and set(witness) == {'expiry_wait_ms', 'held_ms', 'client_before_peer_release',
                'client_reply_ms', 'held_query_sha256', 'arrivals_before_release', 'completed_before_release'} and
                witness['client_before_peer_release'] is True and digest(witness['held_query_sha256']) and
                type(witness['expiry_wait_ms']) is int and 1500 <= witness['expiry_wait_ms'] <= 3000 and
                type(witness['held_ms']) is int and 850 <= witness['held_ms'] <= 2000 and
                type(witness['client_reply_ms']) is int and 0 <= witness['client_reply_ms'] < 850 and
                type(witness['arrivals_before_release']) is int and witness['arrivals_before_release'] == second + 1 and
                type(witness['completed_before_release']) is int and witness['completed_before_release'] == second,
                'view stale delivery lacks a positive held-refresh witness')


def validate_queries(row, spec, role):
    leaves = [query for query in row['queries'] if query['type'] == 'A']
    steps = spec['steps'][:3 if row['kind'] == 'expired' else 2]
    require(len(leaves) == len(steps), 'view warm read performed additional leaf work')
    if row['kind'] == 'expired':
        require(row['replies'][2]['held']['held_query_sha256'] == leaves[2]['query_sha256'],
                'view held witness does not bind the refresh query')
    for query, step in zip(leaves, steps, strict=True):
        expected = None if role == 'original' else dict(address=step['address'], source=step['source'], scope=0)
        require(query['ecs'] == expected, 'view marker leaked to the peer or public ECS was lost')
    expected = Counter({(spec['name'], 'A'): len(steps)})
    if row['validating']:
        expected.update({key: 1 if role == 'original' else len(steps) for key in CHAIN})
    require(Counter((query['name'], query['type']) for query in row['queries']) == expected,
            'view peer work or independent validation chain count differs')
    for query in row['queries']:
        require(query['source'] == '127.0.0.1' and query['rd'] is True and query['cd'] is row['validating'] and
                query['do'] is (row['validating'] or role != 'original') and
                all(digest(query[key]) for key in ('query_sha256', 'reply_sha256')), 'view peer identity or flags differ')
        options = [dict(code=5, data='080a0d0e0f')] if role != 'original' and row['validating'] else []
        if query['ecs'] is not None:
            address = ipaddress.ip_address(query['ecs']['address'])
            source = query['ecs']['source']
            data = (1 if row['family'] == 4 else 2).to_bytes(2, 'big') + bytes([source, 0]) + address.packed[:(source + 7) // 8]
            options.append(dict(code=8, data=data.hex()))
        require(query['options'] == options and (query['type'] == 'A' or query['ecs'] is None),
                'view unexpected EDNS option or trust-query ECS')


def validate_original_cache(row, spec):
    expired = row['kind'] == 'expired'
    require(len(row['retained']) == (6 if expired else 5), 'view original direct state missing')
    for index, records in enumerate(row['retained']):
        expected = {(spec['view_clients'][0], '192.0.2.99' if expired and index >= 3 else '192.0.2.25')}
        if index:
            expected.add((spec['view_clients'][1], '192.0.2.24'))
        answers = [record for record in records if record['type'] == 'A']
        require(len(answers) == len(expected) and {(record['scope'], record['address']) for record in answers} == expected,
                'view original private namespace lost a sibling or selected the other view')
        require(Counter(record['type'] for record in records if record['type'] != 'A') ==
                Counter(['DNSKEY', 'DS'] if row['validating'] else []), 'view original trust objects differ')
        for record in records:
            stale = expired and index == 2 and record['address'] == '192.0.2.25'
            lifetime = (1 if expired else 120) if record['address'] == '192.0.2.25' else 90 if record['address'] == '192.0.2.99' else 120 if record['type'] == 'A' else 60
            require(record['original_ttl'] == lifetime and record['proof'] == ('Secure' if row['validating'] else 'Disabled') and
                    record['expired'] is stale and record['stale'] is stale and
                    all(record[key] is None for key in ('special', 'special_rcode', 'soa_ttl', 'soa_minimum')) and
                    type(record['ttl']) is int and (record['ttl'] == 30 if stale else max(0, lifetime - 5) <= record['ttl'] <= lifetime) and
                    (record['type'] == 'A' or record['scope'] is record['address'] is None),
                    'view original proof, expiry, private identity or lifetime differs')


def validate_cache(row, spec, position):
    snapshots = row['snapshots']
    validate_snapshots(snapshots)
    expired = row['kind'] == 'expired'
    require([snapshot['event'] for snapshot in snapshots] == (['publish', 'publish', 'fallback', 'publish', 'warm', 'warm'] if expired else
                                                           ['publish', 'publish', 'warm', 'warm', 'warm']),
            'view publication, stale fallback or warm observation missing')
    left = route_index(position)
    right = left + {'default': 1, 'conditional': 2, 'native': 3}[position]
    selected_routes = [left, right, left, left, right, left] if expired else [left, right, left, right, left]
    narrow = str(ipaddress.ip_network((spec['steps'][0]['address'], spec['steps'][0]['source'])))
    zero = '0.0.0.0/0' if row['family'] == 4 else '::/0'
    absent = spec.get('omit_peer_ecs', False)
    initial_network = zero if absent else narrow
    initial_source, broad_source = spec['steps'][0]['source'], spec['steps'][1]['source']
    for index, (snapshot, route) in enumerate(zip(snapshots, selected_routes, strict=True)):
        expected = {(left, initial_network, initial_source)}
        if index:
            expected.add((right, zero, broad_source))
        if expired and index >= 3:
            expected.add((left, zero, broad_source))
        in_flight = expired and index == 2
        require(snapshot['pid'] == row['process'] and snapshot['name'] == spec['name'] and
                snapshot['route'] == route and snapshot['generation'] == 0 and snapshot['unchecked'] is False and
                snapshot['need_signatures'] is True and snapshot['failure_count'] == 0 and
                snapshot['flight_count'] == int(in_flight) and snapshot['request_in_flight'] is in_flight and
                snapshot['entry_count'] == len(expected) and
                {(entry['route'], entry['network'], entry['client_source']) for entry in snapshot['entries']} == expected,
                'view cache namespaces, retained scopes or work accounting differ')
        query_index = 2 if expired and index in (2, 3) else index - 1 if expired and index >= 4 else index
        step = spec['steps'][query_index]
        require(snapshot['client_source'] == step['source'] and
                snapshot['ecs'] == str(ipaddress.ip_network((step['address'], step['source']))),
                'view lookup lost the shorter public ECS source')
        for entry in snapshot['entries']:
            initial_left = entry['route'] == left and entry['client_source'] == initial_source
            stale = expired and index >= 2 and initial_left
            lifetime = spec['steps'][0]['peer_ttl'] if initial_left else 120 if entry['route'] == right else 90
            source = spec['steps'][0]['source'] if initial_left else spec['steps'][1]['source']
            answer_scope = 'Some(Absent)' if absent else f'Some(Reported({0 if entry["network"] == zero else spec["steps"][0]["source"]}))'
            require(entry['generation'] == 0 and entry['name'] == spec['name'] and
                    entry['ecs'] == str(ipaddress.ip_network((spec['steps'][0]['address'], source))) and entry['client_source'] == source and
                    entry['validating'] is row['validating'] and entry['fresh'] is (not stale) and entry['eligible'] is True and
                    entry['stale_allowed'] is True and entry['positive'] is True and entry['negative_with_soa'] is False and
                    entry['unchecked'] is entry['retry'] is False and entry['need_signatures'] is entry['signatures_requested'] is True and
                    entry['scope_use'] == 'Covering' and entry['answer_scope'] == answer_scope and
                    type(entry['ttl']) is int and entry['ttl'] == lifetime,
                    'view retained entry policy, signature or expiry differs')
        if snapshot['event'] in ('warm', 'fallback'):
            selected, = [entry for entry in snapshot['entries'] if entry['selected']]
            network = zero if absent or route == right or expired and index >= 3 else narrow
            source = broad_source if route == right or expired and index >= 3 else initial_source
            require((selected['route'], selected['network'], selected['client_source']) == (route, network, source),
                    'view read selected another namespace or stale data after refresh')


def validate_events(row, events):
    expired = row['kind'] == 'expired'
    held = [(index, event) for index, event in enumerate(events) if event['event'] == 'held-query']
    observed = [(index, event) for index, event in enumerate(events) if event['event'] == 'view-held-observation']
    require(len(held) == len(observed) == int(expired), 'view raw held observations missing or unexpected')
    held_index, answered_index = -1, -1
    if expired:
        (held_index, query), = held
        (observed_index, observation), = observed
        witness = row['replies'][2]['held']
        require(query['source'] == '127.0.0.1' and held_index < observed_index and observation['value'] == witness and
                hashlib.sha256(bytes.fromhex(query['query_hex'])).hexdigest() == witness['held_query_sha256'],
                'view raw held query or witness differs')
        answered_index, = [index for index, event in enumerate(events) if index > held_index and event['event'] == 'peer-exchange' and
                          hashlib.sha256(bytes.fromhex(event['query_hex'])).hexdigest() == witness['held_query_sha256']]
        delivered_index, = [index for index, event in enumerate(events) if event['event'] == 'client-exchange' and
                           event['phase'] == row['replies'][2]['phase']]
        require(held_index < delivered_index < observed_index < answered_index and
                sum(event['event'] == 'peer-exchange' for event in events[:observed_index]) == witness['completed_before_release'],
                'view stale reply did not precede the held peer release')
    clients = [(index, event) for index, event in enumerate(events) if event['event'] == 'client-exchange']
    require(len(clients) == len(row['replies']), 'view raw client observations missing')
    for (index, event), report in zip(clients, row['replies'], strict=True):
        completed = sum(prior['event'] == 'peer-exchange' for prior in events[:index])
        pending = expired and held_index < index < answered_index
        require(event['phase'] == report['phase'] and report['peer_completed_exchanges'] == completed and
                report['peer_queries'] == completed + int(pending), 'view raw arrivals and completions were conflated')



def validate(record, role, position, *, spec=None, paths=source_paths, input_path=INPUT, require_current=True):
    if spec is None:
        spec = load_spec()
    assemblies = validate_identity(record, role, position, spec, paths, runner_source, input_path, require_current=require_current)
    if assemblies is not None:
        assemblies['AdvancedForwardingApp'] = app_identity()['sha256']
    rows = record['results']
    require([(r['transport'], r['family'], r['validating'], r['kind'], r['repeat']) for r in rows] == list(profiles(spec, position)),
            'view route/family/validation/schedule/repeat coverage differs')
    ids = {row['process'] for row in rows}
    require(len(ids) == len(rows) and all(type(pid) is int and pid > 0 for pid in ids) and
            len({row['anchor_sha256'] for row in rows}) == len(rows), 'view process or anchor reused')
    certificates = [row['certificate_sha256'] for row in rows if row['transport'] in ('dot', 'doh')]
    require(len(set(certificates)) == len(certificates), 'view synthetic certificate reused')
    profiles_seen = {(row['family'], row['kind']) for row in rows}
    recipes = {key: workload(spec, *key) for key in profiles_seen}
    for row in rows:
        recipe = recipes[row['family'], row['kind']]
        validate_row_identity(row, assemblies)
        validate_replies(row, recipe, role)
        validate_queries(row, recipe, role)
        validate_controls(row, recipe, role, position)
        connections(row['connections'], row['encrypted_exchanges'], row['queries'], row['transport'])
        if role == 'original':
            require(row['snapshots'] == [], 'view original substituted native state')
            validate_original_cache(row, recipe)
        else:
            require(row['retained'] == [], 'view native substituted original state')
            if role == 'observer':
                validate_cache(row, recipe, position)
            else:
                require(row['snapshots'] == [], 'view stock emitted observer state')
    return ids


def comparison(records, *, spec=None):
    if spec is None:
        spec = load_spec()
    differences, cold_scopes = Counter(), Counter()
    original_total, rust_total, warm_delta, observer_delta = 0, 0, 0, 0
    for position in spec['positions']:
        original, stock, observer = [records[role, position] for role in ('original', 'stock', 'observer')]
        require(stock['daemon_sha256'] != observer['daemon_sha256'], 'view observer substituted the stock executable')
        for left, right, observed in zip(original['results'], stock['results'], observer['results'], strict=True):
            original_total += left['replies'][-1]['peer_queries']
            rust_total += right['replies'][-1]['peer_queries']
            cold_scopes[str(left['replies'][0]['ecs']['scope'])] += 1
            for index, (a, b, c) in enumerate(zip(left['replies'], right['replies'], observed['replies'], strict=True)):
                for field in ('do', 'ecs', 'peer_queries', 'peer_completed_exchanges'):
                    if a[field] != b[field]:
                        differences[field] += 1
                for field in ('address', 'ttl'):
                    if a['answers'][0][field] != b['answers'][0][field]:
                        differences[field] += 1
                if a.get('ede', []) != b.get('ede', []):
                    differences['ede'] += 1
                if index >= 3:
                    warm_delta = max(warm_delta, abs(a['answers'][0]['ttl'] - b['answers'][0]['ttl']))
                require({key: value for key, value in b.items() if key not in ('held', 'reply_sha256', 'answers')} ==
                        {key: value for key, value in c.items() if key not in ('held', 'reply_sha256', 'answers')} and
                        [{key: value for key, value in answer.items() if key != 'ttl'} for answer in b['answers']] ==
                        [{key: value for key, value in answer.items() if key != 'ttl'} for answer in c['answers']],
                        'view observer changed a typed answer, public field or peer count')
                delta = max(abs(x['ttl'] - y['ttl']) for x, y in zip(b['answers'], c['answers'], strict=True))
                require(delta <= 1, 'view observer TTL differs beyond one second')
                observer_delta = max(observer_delta, delta)
    return dict(schema=1, case=spec['case'], schedule=spec['schedule'], compared_profiles=192,
                compared_replies=960, differences=dict(sorted(differences.items())),
                original_first_reply_scopes=dict(sorted(cold_scopes.items())), maximum_warm_ttl_delta=warm_delta,
                maximum_observer_ttl_delta=observer_delta, original_peer_queries=original_total, rust_peer_queries=rust_total,
                original_public_ecs_leaf_queries=0, rust_public_ecs_leaf_queries=480, approval='pending independent review')


@ecs_slot()
def verify(folder=FOLDER, *, require_current=True):
    paths = [folder / 'inputs.json', folder / 'original-parent.json'] + [folder / f'{role}-{position}.json'
        for role in ('original', 'stock', 'observer') for position in load_spec()['positions']]
    paths.append(folder / 'comparison.json')
    verify_group(ROOT, paths, GROUP_SHA, 'shorter-source cross-view comparison')
    ids = validate_parent(json.loads((folder / 'original-parent.json').read_bytes()), 'original', 'legacy')
    records, ids = validated_routes(folder, RUST_SHA, validate,
                                    require_current=require_current, legacy=False, controls=ids)
    expected = paired_comparison(folder, COMPARISON_SHA, require_current=require_current)
    require(comparison(records) == expected, 'view comparison differs')
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'shorter-source cross-view selection and refresh state verified.')
