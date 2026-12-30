"""Verify distinct source-zero/covering keys, selection, expiry and view isolation."""

from collections import Counter
import copy
import hashlib
import ipaddress
import json
import struct

import source_zero_views_case as case
from compare_resolver_validation import same_record
from observe_s05_cache import validate_snapshots
from replay_resolver_service import require
from ecs_capture_slot import ecs_slot
from ecs_route_reports import network, paired_witnesses, retained_network, validated_routes
from reviewed_evidence import verify_group
from short_source_views_case import app_identity
from verify_checked_ecs_routes import CHAIN
from verify_overlap_views import main_route, sessions, validate_main_controls
from verify_short_source_ecs import validate_identity, validate_row_identity
from verify_signed_zero_denial import digest

ROOT = case.ROOT
FOLDER = ROOT / 'evidence/s05/source-zero-views'
RUST_SHA = {
    '608c18b5': '6053d1a9ec523aae384dce1fad9768895763987c3ffa5fc9495387173d9553c4',
    'd91aae8d': '576b2367a16d1017c90b0199d2a21aada82ebd4b6008c55a2c5ca8df470c158a',
    '946a9264': '955356485d1e0de37ba49d1b6607f478b4f5ddd1657d9a2abe68fecac1f02fc8',
    '0ffdc971': 'ea3e5c3199a5964109b3a1af6c9d59f7bc4b87823283d19f9e7cfc45b2c44c3b',
    'b142287c': '396a5265d88c9bc2a9a0d479769e373a75433924bc81cf94b5c854fb287d28a6',
    'ee75756b': 'a0ca3db100ff261770de6ed2b200bbce60f4b8710bb101e06af6226284e10080',
}
WITNESS_SHA = {
    '608c18b5': '85b261df7b40b48cb98c24557c0e2b075d1beac884bd82a40fc4c4822dc2295c',
    'd91aae8d': '2dedf49379267c39928547498340c4db8164f73cedcbd09dabf778803c5fbe1d',
    '946a9264': '6a4cdd05830536533a8e0e9c930be3cb593c56800293b53c95c00868ad3d6e59',
    '0ffdc971': 'b623af3cba47b566ac7c82de8c86e63e99eb40867f26f074d8ab713313464eb1',
    'b142287c': 'a6229b6c5df6f0cef8b1dacd2b8c5ed860465d06e516cce3a0790a5b6b403ff7',
    'ee75756b': '97c3b83f05b9daffc6584391a16dd53b0d6126990b756186909076192aad68eb',
}
GROUP_SHA = '0f3b07a2a9d96b8388cb7301f21a54af6a5dfcd1c2b408fbc02194fa355c7d4c'


def selection(row, spec, role, index):
    step = spec['steps'][index]; view = step['view']
    if role == 'original':
        fresh = index >= 8 and view == spec['expired_view'] and spec['expired_class'] == 'zero'
        return f'192.0.2.{80 + view if fresh else 10 + view}', None
    if index < 4:
        return step['peer_answer'], step['entry_class']
    special = index == 8 and spec['expired_class'] == 'cover'
    fresh = index >= 11 and view == spec['expired_view'] and spec['expired_class'] == 'cover'
    return f'192.0.2.{10 + view if special else 80 + view if fresh else 20 + view}', 'zero' if special else 'cover'


def peer_count(row, spec, role, index):
    if role == 'original':
        return (8 if row['validating'] else 1) + int(index >= 2) + int(index >= 8 and spec['expired_class'] == 'zero')
    return (8 if row['validating'] else 1) * min(index + 1, 4) + (
        (2 if row['validating'] else 1) if index >= 11 and spec['expired_class'] == 'cover' else 0)


def query_digests(spec):
    return tuple(hashlib.sha256(case.query_wire(spec, step, index)).hexdigest()
                 for index, step in enumerate(spec['steps']))


def validate_replies(row, spec, role, *, queries=None):
    if queries is None:
        queries = query_digests(spec)
    require(len(row['replies']) == 16, 'source-zero view client phase missing')
    width = 32 if row['family'] == 4 else 128
    for index, (reply, step) in enumerate(zip(row['replies'], spec['steps'], strict=True)):
        address, selected = selection(row, spec, role, index)
        work = peer_count(row, spec, role, index)
        expected = dict(phase=step['id'], id=spec['first_id'] + index, source=step['client_bind'], rcode=0,
                        ad=row['validating'], cd=False, do=row['validating'] or role != 'original',
                        peer_queries=work, peer_completed_exchanges=work, query_sha256=queries[index])
        require(same_record({k: v for k, v in reply.items() if k not in ('answers', 'ecs', 'reply_sha256')}, expected) and
                digest(reply['reply_sha256']), 'source-zero view client flags, inputs or work differ')
        cold = index in (0, 2) or index == 8 and spec['expired_class'] == 'zero'
        scopes = (0, width) if role == 'original' and cold else (width,) if role == 'original' or selected == 'zero' else (0,)
        require(reply['ecs'] in [dict(address=step['address'], source=step['source'], scope=value) for value in scopes],
                'source-zero view public echo or selected report differs')
        answers = [dict(name=spec['name'], type='A', address=address)]
        if row['validating']:
            answers.append(dict(name=spec['name'], type='RRSIG', covered='A', algorithm=15, independently_valid=True))
        require(same_record([{k: v for k, v in rr.items() if k != 'ttl'} for rr in reply['answers']], answers),
                'source-zero view selected answer or signature differs')
        short = index < 8 and step['view'] == spec['expired_view'] and (
            spec['expired_class'] == 'zero' if role == 'original' else selected == spec['expired_class'])
        require(all(type(rr['ttl']) is int and (1 <= rr['ttl'] <= spec['short_ttl'] if short else
                    spec['long_ttl'] - 10 <= rr['ttl'] <= spec['long_ttl']) for rr in reply['answers']),
                'source-zero view answer TTL outside declared short/live bounds')


def validate_queries(row, spec, role):
    original = role == 'original'
    leaves = 2 + (spec['expired_class'] == 'zero') if original else 4 + (spec['expired_class'] == 'cover')
    expected = Counter({(spec['name'], 'A'): leaves})
    if row['validating']:
        expected.update({key: 1 if original else 4 for key in CHAIN})
        if not original and spec['expired_class'] == 'cover':
            expected[spec['name'], 'DNSKEY'] += 1
    require(Counter((q['name'], q['type']) for q in row['queries']) == expected,
            'source-zero view leaf or independent validation work differs')
    indices = [0, 2] + ([8] if spec['expired_class'] == 'zero' else []) if original else list(range(4)) + (
        [11] if spec['expired_class'] == 'cover' else [])
    subnets = [None if original else dict(address=spec['steps'][i]['address'], source=spec['steps'][i]['source'], scope=0)
               for i in indices]
    require(same_record([q['ecs'] for q in row['queries'] if q['type'] == 'A'], subnets),
            'source-zero view leaf order or public disclosure differs')
    source = '127.0.0.1' if spec['upstream_family'] == 4 else '::1'
    for query in row['queries']:
        require(query['source'] == source and query['rd'] is True and query['cd'] is row['validating'] and
                query['do'] is (row['validating'] or not original) and
                all(digest(query[k]) for k in ('query_sha256', 'reply_sha256')),
                'source-zero view peer source, flags or hashes differ')
        options = [dict(code=5, data='080a0d0e0f')] if row['validating'] and not original else []
        if query['type'] != 'A':
            require(query['ecs'] is None, 'source-zero view trust query disclosed ECS')
        elif query['ecs'] is not None:
            subnet = query['ecs']; address = ipaddress.ip_address(subnet['address'])
            value = struct.pack('!HBB', 1 if address.version == 4 else 2, subnet['source'], 0)
            value += address.packed[:(subnet['source'] + 7) // 8]
            options.append(dict(code=8, data=value.hex()))
        require(same_record(query['options'], options), 'source-zero view exact upstream options differ')
    sessions(row['connections'], row['encrypted_exchanges'], row['queries'], row['transport'], source)


def validate_original(row, spec):
    require(len(row['retained']) == 16, 'source-zero view original state phase missing')
    width = 32 if row['family'] == 4 else 128
    clients = [network(client, width) for client in spec['view_clients']]
    expired = clients[spec['expired_view']]
    for index, records in enumerate(row['retained']):
        if index < 4:
            expected = {(network(spec['steps'][i]['client_bind'], width),
                         selection(row, spec, 'original', i)[0]) for i in (0, 2) if i <= index}
        else:
            # Warm group state is independent of the current caller.
            refreshed = index >= 8 and spec['expired_class'] == 'zero'
            expected = {(client, f'192.0.2.{80 + view if refreshed and client == expired else 10 + view}')
                        for view, client in enumerate(clients)}
        require(Counter((retained_network(r['scope']), r['address'])
                        for r in records if r['type'] == 'A') == Counter({key: 1 for key in expected}) and
                Counter(r['type'] for r in records if r['type'] != 'A') == Counter(['DNSKEY', 'DS'] if row['validating'] else []),
                'source-zero view original group contents or trust state differ')
        for record in records:
            short = (record['type'] == 'A' and spec['expired_class'] == 'zero' and index < 8
                     and retained_network(record['scope']) == expired)
            ttl = spec['short_ttl'] if short else spec['long_ttl'] if record['type'] == 'A' else 60
            require(record['original_ttl'] == ttl and type(record['ttl']) is int and
                    (1 <= record['ttl'] <= ttl if short else ttl - 15 <= record['ttl'] <= ttl) and
                    record['expired'] is record['stale'] is False and
                    record['proof'] == ('Secure' if row['validating'] else 'Disabled') and
                    all(record[k] is None for k in ('special', 'special_rcode', 'soa_ttl', 'soa_minimum')),
                    'source-zero view original lifetime, proof or private object differs')


def validate_cache(row, spec, position):
    snapshots = row['snapshots']; validate_snapshots(snapshots)
    require(len(snapshots) == 16, 'source-zero view native state phase missing')
    fills = {(s['view'], s['entry_class']): s for s in spec['steps'][:4]}
    expired_key = spec['expired_view'], spec['expired_class']
    charges = {}
    for index, (snapshot, step) in enumerate(zip(snapshots, spec['steps'], strict=True)):
        retained = set((s['view'], s['entry_class']) for s in spec['steps'][:min(index + 1, 4)])
        if index >= 8:
            retained.remove(expired_key)
            if index >= 11 and spec['expired_class'] == 'cover':
                retained.add(expired_key)
        publish = index < 4 or index == 11 and spec['expired_class'] == 'cover'
        require(snapshot['pid'] == row['process'] and snapshot['event'] == ('publish' if publish else 'warm') and
                snapshot['cached'] is (None if publish else True) and snapshot['name'] == spec['name'] and
                snapshot['route'] == main_route(position, step['view']) and snapshot['generation'] == 0 and
                snapshot['ecs'] == network(step['address'], step['source']) and snapshot['client_source'] == step['source'] and
                snapshot['need_signatures'] is True and snapshot['unchecked'] is snapshot['request_in_flight'] is snapshot['truncated'] is False and
                snapshot['failure_count'] == snapshot['flight_count'] == 0 and
                snapshot['entry_count'] == snapshot['scope_count'] == len(retained),
                'source-zero view actual lookup, retained count, route or work differs')
        keys = {(main_route(position, view), network(fills[view, label]['address'], fills[view, label]['source'])):
                (view, label) for view, label in retained}
        require(Counter((e['route'], e['ecs']) for e in snapshot['entries']) == Counter({k: 1 for k in keys}),
                'source-zero view exact and covering source keys collided or crossed views')
        _, selected = selection(row, spec, 'observer', index)
        for entry in snapshot['entries']:
            view, label = key = keys[entry['route'], entry['ecs']]
            fill = fills[key]; special = label == 'zero'
            fresh = index >= 11 and key == expired_key
            ttl = spec['long_ttl'] if fresh else fill['peer_ttl']
            require(entry['generation'] == 0 and entry['name'] == spec['name'] and entry['client_source'] == fill['source'] and
                    entry['network'] == ('0.0.0.0/0' if row['family'] == 4 else '::/0') and
                    entry['scope_use'] == ('ExactSource(0)' if special else 'Covering'),
                    'source-zero view key metadata differs')
            scope = (32 if row['family'] == 4 else 128) if special else 0
            require(entry['answer_scope'] == f'Some(Reported({scope}))' and entry['ttl'] == ttl and
                    entry['validating'] is row['validating'] and entry['fresh'] is entry['eligible'] is entry['positive'] is
                    entry['need_signatures'] is entry['signatures_requested'] is entry['stale_allowed'] is True and
                    entry['unchecked'] is entry['retry'] is entry['negative_with_soa'] is False and
                    entry['selected'] is (None if publish else view == step['view'] and label == selected),
                    'source-zero view proof, report, selection or retention differs')
            if key in charges and not (fresh and index == 11):
                require(entry['charge'] == charges[key], 'source-zero view warm read churned its reservation')
            charges[key] = entry['charge']
        if index == 8:
            require(snapshot['bytes'] == snapshots[7]['bytes'] - charges[expired_key],
                    'source-zero view expiry did not release exactly the expired byte charge')


def validate(record, role, position, *, require_current=True):
    frozen = case.load_spec()
    assemblies = validate_identity(record, role, position, frozen, case.source_paths, case.runner_source, case.INPUT, require_current=require_current)
    if assemblies is not None:
        app = app_identity(); assemblies |= {app['identity'].split(', ', 1)[0]: app['sha256']}
    require(record['capture_execution'] == dict(configured_workers=4, result_order='declared profiles'),
            'source-zero view capture concurrency or result order differs')
    rows = record['results']
    require([(r['transport'], r['family'], r['validating'], r['kind'], r['repeat']) for r in rows] == list(case.profiles(frozen, position)),
            'source-zero view route/family/expiry/repetition profile missing')
    ids = {r['process'] for r in rows}
    require(len(ids) == len(rows) == 256 and all(type(pid) is int and pid > 0 for pid in ids), 'source-zero view target process reused')
    recipes = {(f, k): case.workload(frozen, f, k) for f in frozen['families'] for k in frozen['kinds']}
    queries = {key: query_digests(spec) for key, spec in recipes.items()}
    for row in rows:
        validate_row_identity(row, assemblies)
        key = row['family'], row['kind']
        spec = recipes[key]
        validate_replies(row, spec, role, queries=queries[key])
        validate_queries(row, spec, role)
        validate_main_controls(row, spec, role, position)
        if role == 'original':
            require(row['snapshots'] == [], 'original source-zero view substituted native state')
            validate_original(row, spec)
        else:
            require(row['retained'] == [], 'native source-zero view substituted original state')
            if role == 'observer':
                validate_cache(row, spec, position)
            else:
                require(row['snapshots'] == [], 'stock source-zero view emitted observer state')
    return ids


def compare_common(current, frozen):
    require(len(current['results']) == len(frozen['results']), 'source-zero view original common profile missing')
    replies = maximum_delta = 0
    scope_variations = []
    for row, parent in zip(current['results'], frozen['results'], strict=True):
        require(all(row[k] == parent[k] for k in ('transport', 'family', 'validating', 'kind', 'repeat')),
                'source-zero view common original profile differs')
        for index, (new, old) in enumerate(zip(row['replies'], parent['replies'], strict=True)):
            require(new['query_sha256'] == old['query_sha256'], 'source-zero view common original input bytes differ')
            left, right = copy.deepcopy(new), copy.deepcopy(old)
            if left['ecs'] != right['ecs']:
                width = 32 if row['family'] == 4 else 128
                require(current['position'] == 'legacy' and index == 0 and
                        {left['ecs']['scope'], right['ecs']['scope']} <= {0, width},
                        'source-zero view common original field differs outside prior bounds')
                scope_variations.append(dict(family=row['family'], validating=row['validating'], repeat=row['repeat'],
                                             old=right['ecs']['scope'], new=left['ecs']['scope']))
                left['ecs']['scope'] = right['ecs']['scope']
            left.pop('reply_sha256'); right.pop('reply_sha256')
            for a, b in zip(left['answers'], right['answers'], strict=True):
                delta = abs(a['ttl'] - b['ttl']); maximum_delta = max(maximum_delta, delta)
                require(delta <= 2, 'source-zero view common original TTL outside bound')
                a.pop('ttl'); b.pop('ttl')
            require(same_record(left, right), 'source-zero view common original typed behavior differs')
            replies += 1
        def state(rows):
            return [Counter(json.dumps({k: v for k, v in rr.items() if k != 'ttl'}, sort_keys=True)
                            for rr in snapshot) for snapshot in rows]
        require(state(row['retained']) == state(parent['retained']), 'source-zero view common original state differs')
        def queries(rows):
            return [{k: v for k, v in q.items() if k not in ('query_sha256', 'reply_sha256')} for q in rows]
        require(same_record(queries(row['queries']), queries(parent['queries'])),
                'source-zero view common original peer disclosure or work differs')
    return dict(processes=len(current['results']), replies=replies, maximum_ttl_delta=maximum_delta,
                initial_scope_variations=scope_variations,
                result='identical client inputs and matching typed original behavior, state and work within prior bounds')


def parent_comparison(controls):
    spec = case.load_spec(); results = {}
    for label, parent_key in (('view', 'views_reference'), ('core', 'core_reference')):
        frozen = json.loads((ROOT / spec['parents'][parent_key]['path']).read_bytes())
        results[label] = compare_common(controls[label], frozen)
    return dict(schema=1, case=spec['case'], schedule=spec['schedule'], comparisons=results)


def comparison(records):
    differences = Counter(); scopes = []; count = profiles = 0
    frozen = case.load_spec()
    recipes = {(f, k): case.workload(frozen, f, k) for f in frozen['families'] for k in frozen['kinds']}
    def typed(reply):
        return {k: ([{x: y for x, y in rr.items() if x != 'ttl'} for rr in value] if k == 'answers' else value)
                for k, value in reply.items() if k != 'reply_sha256'}
    for position in frozen['positions']:
        for original, stock, observer in zip(*(records[role, position]['results'] for role in ('original', 'stock', 'observer')), strict=True):
            profiles += 1
            for index, (a, b, c) in enumerate(zip(original['replies'], stock['replies'], observer['replies'], strict=True)):
                count += 1
                require(a['query_sha256'] == b['query_sha256'] == c['query_sha256'],
                        'source-zero view candidate changed the independent original input')
                require(same_record(typed(b), typed(c)) and all(abs(x['ttl'] - y['ttl']) <= 2
                        for x, y in zip(b['answers'], c['answers'], strict=True)),
                        'source-zero view observer changed client results, work or TTL')
                for field in ('ad', 'do', 'ecs', 'peer_queries'):
                    differences[field] += a[field] != b[field]
                differences['address'] += a['answers'][0]['address'] != b['answers'][0]['address']
                spec = recipes[original['family'], original['kind']]
                cold = index in (0, 2) or index == 8 and spec['expired_class'] == 'zero'
                if cold and a['ecs']['scope']:
                    scopes.append(dict(position=position, transport=original['transport'], family=original['family'],
                                       validating=original['validating'], kind=original['kind'], repeat=original['repeat'],
                                       phase=a['phase'], scope=a['ecs']['scope']))
    return dict(schema=1, case=frozen['case'], schedule=frozen['schedule'], compared_profiles=profiles,
                compared_replies=count, differences={k: v for k, v in sorted(differences.items()) if v},
                original_cold_private_scopes=scopes,
                original_peer_queries=sum(len(r['queries']) for p in frozen['positions'] for r in records['original', p]['results']),
                rust_peer_queries=sum(len(r['queries']) for p in frozen['positions'] for r in records['stock', p]['results']),
                approval='pending independent review')


def validate_witness(record, captures):
    import math
    require((record['schema'], record['case'], record['schedule']) == (1, case.load_spec()['case'], case.load_spec()['schedule']),
            'source-zero view lifecycle witness identity differs')
    frozen = case.load_spec()
    recipes = {(f, k): case.workload(frozen, f, k) for f in frozen['families'] for k in frozen['kinds']}
    planned = [(role, position, row, capture) for (role, position), capture in captures.items() for row in capture['results']]
    require(len(record['observations']) == len(planned), 'source-zero view actual lifecycle observation missing')
    for item, (role, position, row, capture) in zip(record['observations'], planned, strict=True):
        spec = recipes[row['family'], row['kind']]; witness = item['witness']; wait = witness['expiry']
        require((item['role'], item['position'], item['source_commit']) == (role, position, capture['source_commit']) and
                witness['process'] == row['process'] and witness['raw_capture_sha256'] == row['raw_capture_sha256'] and
                digest(witness['inputs_sha256']) and witness['stale_policy'] == 'disabled' and
                witness['selected_sources'] == ['127.0.0.1' if spec['upstream_family'] == 4 else '::1'],
                'source-zero view lifecycle witness lost its actual process, source or policy')
        require(wait['event'] == 'expiry-wait' and wait['expired_view'] == spec['expired_view'] and
                wait['expired_class'] == spec['expired_class'] and
                all(type(wait[k]) in (int, float) and math.isfinite(wait[k]) for k in ('since_prime_ms', 'wait_ms')) and
                spec['short_ttl'] * 1000 + spec['expiry_margin_ms'] <= wait['since_prime_ms'] <= spec['maximum_expiry_ms'] and
                0 <= wait['wait_ms'] <= wait['since_prime_ms'], 'source-zero view elapsed expiry bound differs')
        require(len(witness['listeners']) == 2, 'source-zero view physical listener missing')
        for actual, name in zip(witness['listeners'], ('selected', 'fallback'), strict=True):
            key = 'primary' if name == 'selected' else 'fallback'
            require(actual == dict(event='listener-ready', peer=name, address=spec['upstream'][key],
                    port=spec['upstream'].get(key + '_port', 8854), socket_family=2 if spec['upstream_family'] == 4 else 10,
                    protocol=row['transport']), 'source-zero view listener family, endpoint or protocol differs')


def evidence_paths(folder=FOLDER):
    return [folder / 'inputs.json', folder / 'control-view.json', folder / 'control-core.json',
            *[folder / f'{role}-{p}.json' for role in ('original', 'stock', 'observer') for p in case.load_spec()['positions']],
            folder / 'parent-comparison.json', folder / 'comparison.json', folder / 'lifecycle-witness.json']


@ecs_slot()
def verify(folder=FOLDER, *, require_current=True):
    from verify_overlap_views import validate as validate_view_parent
    from verify_source_zero_routes import validate as validate_core_parent
    verify_group(ROOT, evidence_paths(folder), GROUP_SHA, 'source-zero view lifecycle comparison')
    ids = set()
    controls = {}
    anchors = set()
    certificates = set()
    for label, position, checker in (('view', 'legacy', validate_view_parent), ('core', 'default', validate_core_parent)):
        record = json.loads((folder / f'control-{label}.json').read_bytes())
        found = checker(record, 'original', position)
        require(ids.isdisjoint(found), 'source-zero view common original process reused')
        ids.update(found)
        controls[label] = record
    captures, ids = validated_routes(folder, RUST_SHA, validate,
                                     require_current=require_current, legacy=False, controls=ids)
    for record in captures.values():
        for row in record['results']:
            require(row['anchor_sha256'] not in anchors, 'source-zero view independent anchor reused')
            anchors.add(row['anchor_sha256'])
            if row['certificate_sha256'] is not None:
                require(row['certificate_sha256'] not in certificates, 'source-zero view certificate reused')
                certificates.add(row['certificate_sha256'])
    require(parent_comparison(controls) == json.loads((folder / 'parent-comparison.json').read_bytes()),
            'source-zero view independent common original comparison differs')
    require(comparison(captures) == json.loads((folder / 'comparison.json').read_bytes()),
            'source-zero view field comparison differs')
    witnesses = paired_witnesses(folder / 'lifecycle-witness.json', 'observations', WITNESS_SHA,
                                 require_current=require_current)
    validate_witness(witnesses, captures)
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'source-zero view selection, independent expiry and original common-input processes verified.')
