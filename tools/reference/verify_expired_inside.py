"""Verify covered-client stale fallback, arrival accounting and completed refresh state."""

from collections import Counter
import copy
import hashlib
import ipaddress
import json

from compare_resolver_validation import same_record
from expired_inside_case import ROOT, INPUT, load_spec, profiles, runner_source, source_paths, workload
from observe_s05_cache import validate_snapshots
from replay_resolver_service import require
from ecs_route_reports import validated_routes
from reviewed_evidence import verify_group
import verify_expired_short_source as outside
from verify_checked_ecs_routes import connections
from verify_short_source_ecs import query_wire, validate as validate_live
from verify_short_source_ecs import validate_controls, validate_identity, validate_row_identity
from verify_signed_zero_denial import digest


FOLDER = ROOT / 'evidence/s05/expired-inside-source'
RUST_SHA = {
    '608c18b5': 'a4dc52727c7534fe9f6a043ff9781eeb7c3df8766144ca9cbde9453e0cd6f534',
    'd91aae8d': '075f8d38c5dcd34cd0cd8f90ccdc2641bc84052bd00650a95cac92506ce4b405',
    'a7330b6f': 'b677a91cb66aa83717b1cb878fe129f4932e7e5295016761a81140351ab99d4c',
    '0ffdc971': '17b5683fd8c75ac16403088cef4803b1321cb313ac6de25c6c28347e32a8f039',
    'b142287c': 'e176d9b10f4dea68333a4ca5be33b23fd65459cbfe1b1176ab8b87f0529cbf41',
    'ee75756b': '346ac8f7532084250c299468b7f3af2b1b15d5ffebfa7d9ea7849ec15a684c0a',
}
GROUP_SHA = '94734db215524d40a900f3de7e54e665ea4c6f1b6c5a492136f039ff4e9743e4'


def validate_replies(row, spec, role):
    require(len(row['replies']) == 3, 'inside expiry phase missing')
    first = 8 if row['validating'] else 1
    last = (9 if role == 'original' else 16) if row['validating'] else 2
    for index, (reply, step) in enumerate(zip(row['replies'], spec['steps'], strict=True)):
        stale = index == 1 and role != 'original'
        arrivals = first if index == 0 else first + 1 if stale else last
        completed = first if index == 0 or stale else last
        scope = spec['steps'][0]['source'] if index == 0 or stale else 0
        expected = dict(phase=step['id'], id=spec['first_id'] + index, source=step['client_bind'], rcode=0,
                        ad=row['validating'], cd=False, do=row['validating'] or role != 'original',
                        ecs=dict(address=step['address'], source=step['source'], scope=scope),
                        peer_queries=arrivals, peer_completed_exchanges=completed,
                        query_sha256=hashlib.sha256(query_wire(spec, step, index, False)).hexdigest())
        if stale:
            expected['ede'] = [dict(code=3, text='lab.example.com ' + ('RRSIG' if row['validating'] else 'A') + ' IN')]
        require(same_record({key: value for key, value in reply.items() if key not in ('answers', 'reply_sha256', 'held')}, expected)
                and digest(reply['reply_sha256']), 'inside expiry reply, source, diagnostics or arrival/completion counts differ')
        address = '192.0.2.25' if index == 0 or stale else '192.0.2.99'
        answers = [dict(name=spec['name'], type='A', address=address)]
        if row['validating']:
            answers.append(dict(name=spec['name'], type='RRSIG', covered='A', algorithm=15, independently_valid=True))
        lifetime = 1 if index == 0 else 30 if stale else 90
        require(same_record([{key: value for key, value in answer.items() if key != 'ttl'} for answer in reply['answers']], answers) and
                all(type(answer['ttl']) is int and (89 <= answer['ttl'] <= 90 if index == 2 else answer['ttl'] == lifetime)
                    for answer in reply['answers']), 'inside expiry selected data, proof or lifetime differs')
        if index != 1:
            require('held' not in reply, 'inside held witness attached to the wrong phase')
            continue
        witness = reply.get('held')
        require(type(witness) is dict and set(witness) == {'expiry_wait_ms', 'held_ms', 'client_before_peer_release',
                'client_reply_ms', 'held_query_sha256', 'arrivals_before_release', 'completed_before_release'} and
                witness['client_before_peer_release'] is stale and digest(witness['held_query_sha256']) and
                type(witness['expiry_wait_ms']) is int and 1500 <= witness['expiry_wait_ms'] <= 3000 and
                type(witness['held_ms']) is int and 850 <= witness['held_ms'] <= 2000 and
                type(witness['arrivals_before_release']) is int and witness['arrivals_before_release'] == first + 1 and
                type(witness['completed_before_release']) is int and witness['completed_before_release'] == first and
                ((type(witness['client_reply_ms']) is int and 0 <= witness['client_reply_ms'] < 850) if stale else
                  witness['client_reply_ms'] is None), 'inside expiry held observation missing or inconsistent')


def validate_cache(row, spec, position):
    snapshots = row['snapshots']
    validate_snapshots(snapshots)
    require(len(snapshots) == 4 and [snapshot['event'] for snapshot in snapshots] == ['publish', 'fallback', 'publish', 'warm'],
            'inside expiry publication/fallback/warm sequence differs')
    outside.validate_cache(dict(row, snapshots=[snapshots[0], snapshots[2]]), spec, position)
    narrow = str(ipaddress.ip_network((spec['steps'][0]['address'], spec['steps'][0]['source'])))
    zero = '0.0.0.0/0' if row['family'] == 4 else '::/0'
    published = {entry['network']: entry for entry in snapshots[2]['entries']}
    fallback = dict(snapshots[2], event='fallback', cached=True, entries=[dict(published[narrow], selected=True)],
                    entry_count=1, scope_count=1, bytes=published[narrow]['charge'], flight_count=1, request_in_flight=True)
    require(same_record(snapshots[1], fallback), 'inside stale answer identity or in-flight state differs')
    warm = copy.deepcopy(snapshots[2])
    warm.update(event='warm', cached=True)
    for entry in warm['entries']:
        entry['selected'] = entry['network'] == zero
    require(same_record(snapshots[3], warm), 'inside post-refresh warm read did not select the fresh global object')


def validate_original_cache(row, spec):
    require(len(row['retained']) == 4, 'inside original cache observations missing')
    outside.validate_original_cache(dict(row, retained=row['retained'][:3]), spec)
    outside.validate_original_cache(dict(row, retained=[*row['retained'][:2], row['retained'][3]]), spec)


def validate(record, role, position, *, require_current=True):
    spec = load_spec()
    assemblies = validate_identity(record, role, position, spec, source_paths, runner_source, INPUT, require_current=require_current)
    rows = record['results']
    require([(r['transport'], r['family'], r['validating'], r['kind'], r['repeat']) for r in rows] == list(profiles(spec, position)),
            'inside expiry route/family/validation/repeat coverage differs')
    ids = {row['process'] for row in rows}
    require(len(ids) == len(rows) and all(type(pid) is int and pid > 0 for pid in ids) and
            len({row['anchor_sha256'] for row in rows}) == len(rows), 'inside process or generated anchor reused')
    certs = [row['certificate_sha256'] for row in rows if row['transport'] in ('dot', 'doh')]
    require(len(certs) == len(set(certs)), 'inside generated certificate reused')
    profiles_seen = {(row['family'], row['kind']) for row in rows}
    recipes = {key: workload(spec, *key, position == 'legacy') for key in profiles_seen}
    for row in rows:
        recipe = recipes[row['family'], row['kind']]
        validate_row_identity(row, assemblies)
        if position == 'legacy':
            outside.validate_replies(row, recipe, role, True)
            outside.validate_original_cache(row, recipe)
        else:
            validate_replies(row, recipe, role)
            if role == 'original':
                validate_original_cache(row, recipe)
        outside.validate_queries(row, dict(recipe, steps=recipe['steps'][:2]), role)
        validate_controls(row, recipe, role, position)
        connections(row['connections'], row['encrypted_exchanges'], row['queries'], row['transport'])
        if role == 'original':
            require(row['snapshots'] == [], 'inside original substituted native state')
        else:
            require(row['retained'] == [], 'inside native substituted original state')
            if role == 'observer':
                validate_cache(row, recipe, position)
            else:
                require(row['snapshots'] == [], 'inside stock emitted observer state')
    return ids


def validate_hold_events(row, events, role):
    held, = [(index, event) for index, event in enumerate(events) if event['event'] == 'held-query']
    observed, = [(index, event) for index, event in enumerate(events) if event['event'] == 'inside-held-observation']
    witness = row['replies'][1]['held']
    require(held[1]['source'] == '127.0.0.1' and held[0] < observed[0] and observed[1]['value'] == witness and
            hashlib.sha256(bytes.fromhex(held[1]['query_hex'])).hexdigest() == witness['held_query_sha256'],
            'inside raw held request or witness binding differs')
    answered, = [(index, event) for index, event in enumerate(events) if event['event'] == 'peer-exchange' and
                  hashlib.sha256(bytes.fromhex(event['query_hex'])).hexdigest() == witness['held_query_sha256']]
    delivered, = [(index, event) for index, event in enumerate(events) if event['event'] == 'client-exchange' and
                  event['phase'] == row['replies'][1]['phase']]
    early = role != 'original'
    require(observed[0] < answered[0] and (delivered[0] < observed[0] if early else answered[0] < delivered[0]) and
            len([event for event in events[:observed[0]] if event['event'] == 'peer-exchange']) == witness['completed_before_release'] and
            not any(event['event'] == 'unexpected-duplicate-client' for event in events),
            'inside raw stale delivery, release order, completion count or duplicate reply differs')
    clients = [(index, event) for index, event in enumerate(events) if event['event'] == 'client-exchange']
    require(len(clients) == len(row['replies']), 'inside raw reply observations missing')
    for (index, event), report in zip(clients, row['replies'], strict=True):
        completed = len([prior for prior in events[:index] if prior['event'] == 'peer-exchange'])
        pending = held[0] < index < answered[0]
        require(event['phase'] == report['phase'] and report['peer_completed_exchanges'] == completed and
                report['peer_queries'] == completed + int(pending),
                'inside raw incoming-query and completed-exchange counts were conflated')


def comparison(records):
    differences, warm_delta = Counter(), 0
    original, stock = [[row for position in load_spec()['positions'] for row in records[role, position]['results']]
                       for role in ('original', 'stock')]
    for left, right in zip(original, stock, strict=True):
        for index, (a, b) in enumerate(zip(left['replies'], right['replies'], strict=True)):
            for field in ('do', 'ecs', 'peer_queries', 'peer_completed_exchanges'):
                if a[field] != b[field]:
                    differences[field] += 1
            for field in ('address', 'ttl'):
                if a['answers'][0][field] != b['answers'][0][field]:
                    differences[field] += 1
            if a.get('ede', []) != b.get('ede', []):
                differences['ede'] += 1
            if index == 2:
                warm_delta = max(warm_delta, abs(a['answers'][0]['ttl'] - b['answers'][0]['ttl']))
    return dict(schema=1, case=load_spec()['case'], schedule=load_spec()['schedule'], compared_profiles=96,
                compared_replies=288, differences=dict(sorted(differences.items())), maximum_warm_ttl_delta=warm_delta,
                original_peer_queries=sum(row['replies'][-1]['peer_queries'] for row in original),
                rust_peer_queries=sum(row['replies'][-1]['peer_queries'] for row in stock),
                approval='pending independent review')


def verify(folder=FOLDER, *, require_current=True):
    paths = [folder / 'inputs.json', folder / 'live-parent-controls.json', folder / 'original-legacy.json'] + [
        folder / f'{role}-{position}.json' for role in ('original', 'stock', 'observer') for position in load_spec()['positions']]
    paths.append(folder / 'comparison.json')
    verify_group(ROOT, paths, GROUP_SHA, 'expired covered-client comparison')
    live = json.loads((folder / 'live-parent-controls.json').read_bytes())
    ids = validate_live(live, 'original', 'legacy')
    records, ids = validated_routes(folder, RUST_SHA, validate, require_current=require_current, controls=ids)
    for position in load_spec()['positions']:
        stock, observer = [records[role, position] for role in ('stock', 'observer')]
        require(stock['daemon_sha256'] != observer['daemon_sha256'], 'inside observer substituted stock executable')
        for left, right in zip(stock['results'], observer['results'], strict=True):
            for a, b in zip(left['replies'], right['replies'], strict=True):
                require({key: value for key, value in a.items() if key not in ('held', 'reply_sha256')} ==
                        {key: value for key, value in b.items() if key not in ('held', 'reply_sha256')},
                        'inside observer changed a typed reply or work count')
    expected = folder / 'comparison.json'
    if require_current:
        expected = folder / 'comparison-0ffdc971.json'
        verify_group(ROOT, [expected], '66ffebdfe998dc34774d76f3f62e0c7b8e6e03fd013dbaf5ec31685156484fce',
                     'covered-client TTL comparison')
    require(comparison(records) == json.loads(expected.read_bytes()), 'inside expiry comparison differs')
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'covered-client expiry, refresh completion and direct state verified.')
