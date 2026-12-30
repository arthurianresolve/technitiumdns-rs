"""Verify source classifications and capped echoes against independent frozen inputs."""

from collections import Counter
import hashlib
import ipaddress
import json
import struct

from compare_resolver_validation import same_record
from encrypted_zero_denial_case import route_index
from observe_s05_cache import validate_snapshots
from replay_resolver_service import require
from ecs_route_reports import validated_routes
from reviewed_evidence import verify_group
from special_source_cap_case import (
    ROOT, INPUT, POSITIONS, load_spec, profiles, query_wire, runner_source,
    source_paths, workload,
)
from verify_checked_ecs_routes import CHAIN, connections
from verify_short_source_ecs import validate_controls, validate_identity, validate_row_identity
from verify_signed_zero_denial import digest

FOLDER = ROOT / 'evidence/s05/special-source-cap-routes'
RUST_SHA = {
    '608c18b5': '34ccd696fe125a61d3665168bf4fa28027c78ff3b75293ef48c7d3d1b239b356',
    'd91aae8d': '18e7001daff38b7f3a118529376c647b03a92b0eaec13f18bfff3615b33af987',
    'a7330b6f': '0d265ddac670b3502cf79535356856b8a13be7d1f98cd533329d1c0e7d565e12',
    '0ffdc971': 'f0fdf94366a63cf035789ee2a4cb4397e3ff7608e14b93f0ffa5c2b8887e6603',
    'b142287c': 'b88002d4ce1106f0a1d812c151f9864fe8a11d2b2d3b1de2cc21c38c7787ce26',
    'ee75756b': 'c8052cb4339fe858bdb2b0d157d41ceb4cab24e2df9f22c491d26439b30ee527',
}
GROUP_SHA = 'db523f4223f2c25dbf8553a5ee8e20313863cbb7330aa7dbd0f2c7dbb7afaee8'


def compare_parents(record):
    spec = load_spec()
    require(record['role'] == 'original' and record['position'] == 'legacy' and len(record['results']) == 4,
            'source/cap common original controls missing')
    count = 0
    for row in record['results']:
        parent = json.loads((ROOT / spec['parents'][row['kind']]['reference']).read_bytes())
        baseline = (parent['trial']['exchanges'] if row['kind'] == 'benchmark-v4' else [parent['trial']['cold'], parent['trial']['warm']])
        require(len(row['replies']) == len(baseline), 'source/cap common original phase missing')
        for reply, original in zip(row['replies'], baseline, strict=True):
            require(reply['query_sha256'] == hashlib.sha256(bytes.fromhex(original['query_hex'])).hexdigest() and
                    reply['reply_sha256'] == hashlib.sha256(bytes.fromhex(original['response_hex'])).hexdigest(),
                    'source/cap common original client bytes differ')
            count += 1
        expected = (Counter((r['ecs'], r['address']) for r in parent['trial']['cache_records']) if row['kind'] == 'benchmark-v4' else
                    Counter({('2001:db8:1:100::/56', '192.0.2.56'): 1}))
        require(Counter((r['scope'], r['address']) for r in row['retained'][-1] if r['type'] == 'A') == expected,
                'source/cap common original retained state differs')
        require(len(row['queries']) == (2 if row['kind'] == 'benchmark-v4' else 1), 'source/cap common original peer work differs')
    return dict(compared_original_processes=4, compared_client_replies=count, compared_peer_exchanges=6,
                parents={kind: {key: value for key, value in parent.items() if key.endswith('_sha256')}
                         for kind, parent in spec['parents'].items()}, result='exact common client packets and typed cache/peer state')


def sends_ecs(spec, role):
    return spec['original_ecs' if role == 'original' else 'native_ecs']


def validate_replies(row, spec, role, legacy=False):
    first = 8 if row['validating'] else 1
    separate = spec['mode'] == 'inferred' and sends_ecs(spec, role)
    last = first + (1 if role == 'original' or not row['validating'] else 8) if separate else first
    require(len(row['replies']) == len(spec['steps']), 'source/cap client phase missing')
    for index, (reply, step) in enumerate(zip(row['replies'], spec['steps'], strict=True)):
        address = spec['address_right'] if index == 2 and separate else spec['address_left']
        ecs = None
        if spec['mode'] == 'explicit-cap':
            subnet = step['client_ecs'];client = ipaddress.ip_network((subnet['address'], subnet['source']), strict=False)
            if role == 'original' and index == 0:
                network = ipaddress.ip_network((subnet['address'], spec['maximum']), strict=False)
                ecs = dict(address=str(network.network_address), source=spec['maximum'], scope=spec['peer_scope'])
            else:
                ecs = dict(address=str(client.network_address), source=subnet['source'],
                           scope=spec['maximum'] if role == 'original' else spec['peer_scope'])
        expected = dict(phase=step['id'], id=spec['first_id'] + index, source=step['client_bind'], rcode=0,
                        ad=row['validating'], cd=False, do=row['validating'] or role != 'original', ecs=ecs,
                        peer_queries=last if index == 2 else first,
                        query_sha256=hashlib.sha256(query_wire(spec, step, index, legacy)).hexdigest())
        require(same_record({key: value for key, value in reply.items() if key not in ('answers', 'reply_sha256')}, expected),
                'source/cap client flags, value, echo, source or work differs')
        answers = [dict(name=spec['name'], type='A', address=address)]
        if row['validating']:
            answers.append(dict(name=spec['name'], type='RRSIG', covered='A', algorithm=15, independently_valid=True))
        require(same_record([{key: value for key, value in rr.items() if key != 'ttl'} for rr in reply['answers']], answers) and
                all(type(rr['ttl']) is int and spec['ttl'] - 5 <= rr['ttl'] <= spec['ttl'] for rr in reply['answers']),
                'source/cap selected data, proof or lifetime differs')


def emitted_prefixes(spec, role):
    if not sends_ecs(spec, role):
        return [None]
    if spec['mode'] == 'explicit-cap':
        return [str(ipaddress.ip_network((spec['client_address'], spec['maximum']), strict=False))]
    return [str(ipaddress.ip_network((spec['steps'][index]['client_bind'], spec['maximum']), strict=False)) for index in (0, 2)]


def validate_queries(row, spec, role):
    prefixes = emitted_prefixes(spec, role)
    count = len(prefixes)
    expected = Counter({(spec['name'], 'A'): count})
    if row['validating']:
        expected.update({key: 1 if role == 'original' else count for key in CHAIN})
    require(Counter((q['name'], q['type']) for q in row['queries']) == expected,
            'source/cap leaf or authenticated-chain work differs')
    subnets = [None if prefix is None else dict(address=str(ipaddress.ip_network(prefix).network_address),
               source=ipaddress.ip_network(prefix).prefixlen, scope=0) for prefix in prefixes]
    require(same_record([q['ecs'] for q in row['queries'] if q['type'] == 'A'], subnets),
            'source/cap source-class disclosure or capped prefix differs')
    for query in row['queries']:
        require(query['source'] == '127.0.0.1' and query['rd'] is True and query['cd'] is row['validating'] and
                query['do'] is (row['validating'] or role != 'original') and
                all(digest(query[key]) for key in ('query_sha256', 'reply_sha256')),
                'source/cap peer flags, source or packet binding differs')
        options = [dict(code=5, data='080a0d0e0f')] if role != 'original' and row['validating'] else []
        if query['type'] != 'A':
            require(query['ecs'] is None, 'source/cap DNSSEC trust query disclosed ECS')
        elif query['ecs'] is not None:
            subnet = query['ecs'];address = ipaddress.ip_address(subnet['address'])
            data = struct.pack('!HBB', 1 if address.version == 4 else 2, subnet['source'], 0) + address.packed[:(subnet['source'] + 7) // 8]
            options.append(dict(code=8, data=data.hex()))
        require(same_record(query['options'], options), 'source/cap actual upstream option bytes differ')


def validate_original_cache(row, spec):
    prefixes = emitted_prefixes(spec, 'original')
    require(len(row['retained']) == len(spec['steps']), 'source/cap original direct state missing')
    for index, records in enumerate(row['retained']):
        expected = Counter({(prefixes[0], spec['address_left']): 1})
        if index == 2 and len(prefixes) == 2:
            expected[prefixes[1], spec['address_right']] = 1
        require(Counter((None if r['scope'] is None else str(ipaddress.ip_network(r['scope'])), r['address'])
                        for r in records if r['type'] == 'A') == expected and
                Counter(r['type'] for r in records if r['type'] != 'A') == Counter(['DNSKEY', 'DS'] if row['validating'] else []),
                'source/cap original scoped/unscoped state or trust objects differ')
        for record in records:
            ttl = spec['ttl'] if record['type'] == 'A' else 60
            require(record['original_ttl'] == ttl and type(record['ttl']) is int and ttl - 5 <= record['ttl'] <= ttl and
                    record['expired'] is record['stale'] is False and record['proof'] == ('Secure' if row['validating'] else 'Disabled') and
                    record['special'] is record['special_rcode'] is record['soa_ttl'] is record['soa_minimum'] is None and
                    (record['type'] == 'A' or record['scope'] is record['address'] is None),
                    'source/cap original retained proof, TTL or object class differs')


def validate_cache(row, spec, position):
    snapshots = row['snapshots'];prefixes = emitted_prefixes(spec, 'observer')
    validate_snapshots(snapshots)
    require([s['event'] for s in snapshots] == ['publish', 'warm', 'publish' if len(prefixes) == 2 else 'warm'],
            'source/cap publication and warm/cross-source selection differ')
    explicit = spec['mode'] == 'explicit-cap'
    for index, snapshot in enumerate(snapshots):
        lookup = prefixes[1] if index == 2 and len(prefixes) == 2 else prefixes[0]
        expected = prefixes if index == 2 else prefixes[:1]
        require(snapshot['pid'] == row['process'] and snapshot['route'] == route_index(position) and snapshot['generation'] == 0 and
                snapshot['name'] == spec['name'] and snapshot['ecs'] == lookup and
                snapshot['client_source'] == (spec['client_source'] if explicit else None) and
                snapshot['need_signatures'] is True and snapshot['unchecked'] is snapshot['request_in_flight'] is snapshot['truncated'] is False and
                snapshot['failure_count'] == snapshot['flight_count'] == 0 and snapshot['entry_count'] == len(expected) and
                snapshot['scope_count'] == (len(expected) if prefixes[0] is not None else 0) and
                Counter(e['network'] for e in snapshot['entries']) == Counter(expected),
                'source/cap cache partition, actual source, scope index or work state differs')
        warm = index == 1 or index == 2 and len(prefixes) == 1
        for entry in snapshot['entries']:
            scoped = entry['network'] is not None
            report = spec.get('peer_scope', spec['maximum'])
            require(entry['route'] == route_index(position) and entry['generation'] == 0 and entry['name'] == spec['name'] and
                    entry['ecs'] == entry['network'] and entry['client_source'] == (spec['client_source'] if explicit else None) and
                    entry['scope_use'] == ('Covering' if scoped else None) and
                    entry['answer_scope'] == (f'Some(Reported({report}))' if scoped else 'None') and
                    entry['validating'] is row['validating'] and entry['ttl'] == spec['ttl'] and
                    entry['fresh'] is entry['eligible'] is entry['positive'] is entry['need_signatures'] is
                    entry['signatures_requested'] is entry['stale_allowed'] is True and
                    entry['unchecked'] is entry['retry'] is entry['negative_with_soa'] is False and
                    entry['selected'] is (True if warm else None), 'source/cap retained lifetime, proof, scope provenance or actual selection differs')
        if warm:
            require(snapshot['cached'] is True and snapshot['bytes'] == snapshots[0]['bytes'],
                    'source/cap warm selection changed its reservation or missed cache')


def validate(record, role, position, *, require_current=True):
    spec = load_spec()
    assemblies = validate_identity(record, role, position, spec, source_paths, runner_source, INPUT, require_current=require_current)
    rows = record['results']
    require([(r['transport'],r['family'],r['validating'],r['kind'],r['repeat']) for r in rows] == list(profiles(spec, position)),
            'source/cap profile, address class, validation or repeats missing')
    ids = {r['process'] for r in rows}
    require(len(ids) == len(rows) and all(type(pid) is int and pid > 0 for pid in ids), 'source/cap process reused')
    require(len({r['anchor_sha256'] for r in rows}) == len(rows), 'source/cap generated anchor reused')
    certs = [r['certificate_sha256'] for r in rows if r['transport'] in ('dot','doh')]
    require(len(set(certs)) == len(certs), 'source/cap generated certificate reused')
    profiles_seen = {(row['family'], row['kind']) for row in rows}
    recipes = {key: workload(spec, *key, position == 'legacy') for key in profiles_seen}
    for row in rows:
        recipe = recipes[row['family'], row['kind']]
        validate_row_identity(row,assemblies)
        validate_replies(row,recipe,role,position == 'legacy')
        require(all(digest(r['reply_sha256']) for r in row['replies']), 'source/cap client reply binding missing')
        validate_queries(row,recipe,role)
        validate_controls(row,recipe,role,position)
        connections(row['connections'],row['encrypted_exchanges'],row['queries'],row['transport'])
        require(len(row['connections']) == (0 if row['transport'] == 'udp' else 1 if role == 'original' else len(emitted_prefixes(recipe,role))),
                'source/cap selected-upstream session count differs')
        if role == 'original':
            require(row['snapshots'] == [], 'source/cap original substituted native state')
            validate_original_cache(row,recipe)
        else:
            require(row['retained'] == [], 'source/cap native substituted original state')
            if role == 'observer':validate_cache(row,recipe,position)
            else:require(row['snapshots'] == [], 'source/cap stock emitted observer state')
    return ids


def comparison(records):
    def typed(reply):
        return {key: ([{k:v for k,v in rr.items() if k != 'ttl'} for rr in value] if key == 'answers' else value)
                for key,value in reply.items() if key != 'reply_sha256'}
    totals=Counter();details=[]
    for recipe in load_spec()['recipes']:
        counts=Counter();profiles_count=0
        for position in POSITIONS:
            for left,right,observed in zip(*(records[role,position]['results'] for role in ('original','stock','observer')),strict=True):
                if left['kind'] != recipe['kind']:continue
                profiles_count+=1
                for a,b,c in zip(left['replies'],right['replies'],observed['replies'],strict=True):
                    for field in ('ad','do','ecs','peer_queries'):counts[field]+=int(a[field] != b[field])
                    counts['address']+=int(a['answers'][0]['address'] != b['answers'][0]['address'])
                    require(same_record(typed(b),typed(c)) and all(abs(x['ttl']-y['ttl']) <= 1 for x,y in zip(b['answers'],c['answers'],strict=True)),
                            'source/cap observer changed client results, TTL or peer work')
        totals.update(counts)
        details.append(dict(kind=recipe['kind'],mode=recipe['mode'],family=recipe['family'],profiles=profiles_count,
                            differences={k:v for k,v in sorted(counts.items()) if v}))
    return dict(schema=1,case=load_spec()['case'],schedule=load_spec()['schedule'],compared_profiles=sum(d['profiles'] for d in details),
                compared_replies=sum(d['profiles'] for d in details)*3,differences={k:v for k,v in sorted(totals.items()) if v},details=details,
                original_peer_queries=sum(len(r['queries']) for p in POSITIONS for r in records['original',p]['results']),
                rust_peer_queries=sum(len(r['queries']) for p in POSITIONS for r in records['stock',p]['results']),approval='pending independent review')


def evidence_paths(folder=FOLDER):
    return [folder/'inputs.json',folder/'original-legacy.json',folder/'parent-comparison.json',
            *[folder/f'{role}-{p}.json' for role in ('original','stock','observer') for p in POSITIONS],folder/'comparison.json']


def verify(folder=FOLDER, *, require_current=True):
    verify_group(ROOT, evidence_paths(folder), GROUP_SHA, 'combined source-classification and capped-echo route campaign')
    records, ids = validated_routes(folder, RUST_SHA, validate, require_current=require_current)
    require(compare_parents(records['original', 'legacy']) == json.loads((folder / 'parent-comparison.json').read_bytes()),
            'source/cap common controls differ')
    require(comparison(records) == json.loads((folder / 'comparison.json').read_bytes()), 'source/cap comparison differs')
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'combined source/cap route trials and independent parent controls verified.')
