"""Verify actual private groups and independently scoped native views."""

from collections import Counter
import copy
import hashlib
import ipaddress
import json
import struct

from compare_resolver_validation import same_record
from overlap_views_case import INPUT, ROOT, app_identity, load_spec, profiles, query_wire, runner_source, source_paths, workload
from replay_resolver_service import require
from ecs_capture_slot import ecs_slot
from ecs_route_reports import network, paired_witnesses, retained_network, validated_routes
from observe_s05_cache import validate_snapshots
from reviewed_evidence import verify_group
from verify_checked_ecs_routes import CHAIN
from verify_signed_zero_denial import digest
from verify_short_source_ecs import validate_controls, validate_identity, validate_row_identity
from verify_short_source_views import validate_original_cache as validate_parent_cache
from verify_short_source_views import validate_queries as validate_parent_queries
from verify_short_source_views import validate_replies as validate_parent_replies


FOLDER = ROOT / 'evidence/s05/overlap-views'
RUST_SHA = {
    '608c18b5': '8a3f07ed1a26c4135854f065fda256f3d40f8533ef1a471b94d9844f6c59e8e4',
    'd91aae8d': 'f54d3024bfba502a932251e7b1230ad2d94396ebef6266aef2d0ebb67956a331',
    '946a9264': '388b2037707886fef9689ea7bc0fa15c4ae9d07ec8d24101c76fec89c50fe335',
    '0ffdc971': 'bb0795a27f27707ac7656551e6653e5861b593f348cacd708db7aa1ca0f3b1c2',
    'b142287c': '684f1f887ec49646d5a127fdfe09618551fbed2ed98cfb02f4893c5f75a6c6d4',
    'ee75756b': 'ccdcf87f1da3323cd6b0acf1ed201fbde097159e3a4deb7465bbada9249f4157',
}
WITNESS_SHA = {
    '608c18b5': 'e6f4250df2050586b7153a9465ce9d655cbfb2514d9be38be585b5f7edc54c20',
    'd91aae8d': '3c090dd9201aa1bf0a19865570117af38d949eaad56f362e8844716426009ae7',
    '946a9264': 'b0d7a1eb8bfa1b796facb7571ee14995b4d5734ad8c6ae00abc2bf358247dd8c',
    '0ffdc971': 'b4ea6e2b127cbce5b6de8198ae5c57d7bebc9dd36e612f501460b318db32b77a',
    'b142287c': '10943bff7b1318dcdcb5ea4693ef751f73db7a11e79685da97bae4351db210ae',
    'ee75756b': '01b3bc804a3dc8f7db4fa9d1c7b3e77ceaaee2a256da099ba4c8a3c62086dc9c',
}
GROUP_SHA = '504e52d0935f7253ea8277df71651f5f00d6e2b4ec1f1d2c6888ad47c39fd375'


def main_route(position, view):
    width = {'default': 1, 'conditional': 2, 'native': 3}[position]
    return view * width + width - 1


def sessions(connections, exchanges, queries, transport, source):
    if transport == 'udp':
        require(connections == exchanges == [], 'overlap-view UDP substituted sessions')
        return
    require(len(exchanges) == len(queries) and [c['connection'] for c in connections] == list(range(len(connections))),
            'overlap-view session or exchange identity missing')
    counts = Counter()
    for exchange, query in zip(exchanges, queries, strict=True):
        require(type(exchange['connection']) is int and 0 <= exchange['connection'] < len(connections) and
                exchange['transport'] == {'tcp': 'tcp', 'dot': 'dot', 'doh': 'h2'}[transport] and
                all(exchange[k] == query[k] for k in ('query_sha256', 'reply_sha256')),
                'overlap-view session did not own its actual exchange')
        counts[exchange['connection']] += 1
    for c in connections:
        require(c['source'] == source and type(c['requests']) is int and c['requests'] == counts[c['connection']] and
                c['tls'] == (None if transport == 'tcp' else 'TLSv1.3') and
                c['alpn'] in (('h2',) if transport == 'doh' else (None, 'dot') if transport == 'dot' else (None,)),
                'overlap-view physical source, TLS/ALPN or session work differs')


def validate_main_replies(row, spec, role):
    require(len(row['replies']) == 10, 'overlap-view main client phase missing')
    first = 8 if row['validating'] else 1
    increment = 8 if row['validating'] and role != 'original' else 1
    for index, (reply, step) in enumerate(zip(row['replies'], spec['steps'], strict=True)):
        view = step['view']
        selected = next(s for s in spec['steps'][:4] if s['view'] == view and
                        (s['variant'].endswith('narrow') if role == 'original' else s['variant'] == step['variant']))
        do = step.get('want_do', spec['want_do'])
        cold = index in (0, 2) if role == 'original' else index < 4
        ad = row['validating'] and ((do or cold) if role == 'original' else (do or step.get('request_ad', False)))
        fills = (1 if index < 2 else 2) if role == 'original' else min(index + 1, 4)
        expected = dict(phase=step['id'], id=spec['first_id'] + index, source=step['client_bind'], rcode=0,
                        ad=ad, cd=False, do=do and (row['validating'] or role != 'original'),
                        peer_queries=first + (fills - 1) * increment, peer_completed_exchanges=first + (fills - 1) * increment,
                        query_sha256=hashlib.sha256(query_wire(spec, step, index)).hexdigest())
        require(same_record({k: v for k, v in reply.items() if k not in ('answers', 'reply_sha256', 'ecs')}, expected) and
                digest(reply['reply_sha256']), 'overlap-view client flags, inputs, work or source differ')
        if role == 'original':
            marker = 32 if row['family'] == 4 else 128
            scopes = (0, marker) if index == 0 else (0,) if cold else (marker,)
        else:
            scopes = (selected['peer_scope'],)
        require(reply['ecs'] in [dict(address=step['address'], source=step['source'], scope=s) for s in scopes],
                'overlap-view public scope or original private marker differs')
        answers = [dict(name=spec['name'], type='A', address=selected['peer_answer'])]
        if row['validating'] and do:
            answers.append(dict(name=spec['name'], type='RRSIG', covered='A', algorithm=15, independently_valid=True))
        require(same_record([{k: v for k, v in rr.items() if k != 'ttl'} for rr in reply['answers']], answers) and
                all(type(rr['ttl']) is int and 115 <= rr['ttl'] <= 120 for rr in reply['answers']),
                'overlap-view selected data, proof visibility or TTL differs')


def validate_main_queries(row, spec, role):
    indices = (0, 2) if role == 'original' else range(4)
    expected = Counter({(spec['name'], 'A'): len(indices)})
    if row['validating']:expected.update({key: 1 if role == 'original' else 4 for key in CHAIN})
    require(Counter((q['name'], q['type']) for q in row['queries']) == expected, 'overlap-view leaf or trust work differs')
    subnets = [None if role == 'original' else dict(address=spec['steps'][i]['address'], source=spec['steps'][i]['source'], scope=0)
               for i in indices]
    require(same_record([q['ecs'] for q in row['queries'] if q['type'] == 'A'], subnets),
            'overlap-view actual public-prefix disclosure or order differs')
    source = '127.0.0.1' if spec['upstream_family'] == 4 else '::1'
    for q in row['queries']:
        require(q['source'] == source and q['rd'] is True and q['cd'] is row['validating'] and
                q['do'] is (row['validating'] or role != 'original') and
                all(digest(q[k]) for k in ('query_sha256', 'reply_sha256')), 'overlap-view upstream source, flags or hashes differ')
        options = [dict(code=5, data='080a0d0e0f')] if role != 'original' and row['validating'] else []
        if q['type'] != 'A':require(q['ecs'] is None, 'overlap-view trust query disclosed ECS')
        elif q['ecs'] is not None:
            subnet=q['ecs'];address=ipaddress.ip_address(subnet['address'])
            data=struct.pack('!HBB',1 if address.version==4 else 2,subnet['source'],0)+address.packed[:(subnet['source']+7)//8]
            options.append(dict(code=8,data=data.hex()))
        require(same_record(q['options'],options), 'overlap-view upstream option bytes differ')


def validate_main_original(row, spec):
    require(len(row['retained']) == 10, 'overlap-view original state missing')
    for index, records in enumerate(row['retained']):
        fills = [s for i,s in enumerate(spec['steps'][:4]) if i in (0,2) and i <= index]
        expected = Counter((network(s['client_bind'],32 if row['family']==4 else 128),s['peer_answer']) for s in fills)
        require(Counter((retained_network(r['scope']),r['address']) for r in records if r['type']=='A') == expected and
                Counter(r['type'] for r in records if r['type']!='A') == Counter(['DNSKEY','DS'] if row['validating'] else []),
                'overlap-view original private group namespace or trust state differs')
        for r in records:
            ttl=120 if r['type']=='A' else 60
            require(r['original_ttl']==ttl and type(r['ttl']) is int and ttl-5<=r['ttl']<=ttl and
                    r['expired'] is r['stale'] is False and r['proof']==('Secure' if row['validating'] else 'Disabled') and
                    r['special'] is r['special_rcode'] is r['soa_ttl'] is r['soa_minimum'] is None,
                    'overlap-view original proof, TTL or retained object differs')


def validate_main_cache(row, spec, position):
    snapshots=row['snapshots'];validate_snapshots(snapshots)
    require(len(snapshots)==10,'overlap-view native state missing')
    charges={}
    for index,(snapshot,step) in enumerate(zip(snapshots,spec['steps'],strict=True)):
        warm=index>=4;fills=spec['steps'][:min(index+1,4)]
        require(snapshot['pid']==row['process'] and snapshot['event']==('warm' if warm else 'publish') and
                snapshot['route']==main_route(position,step['view']) and snapshot['generation']==0 and
                snapshot['name']==spec['name'] and snapshot['ecs']==network(step['address'],step['source']) and
                snapshot['client_source']==step['source'] and snapshot['need_signatures'] is True and
                snapshot['unchecked'] is snapshot['request_in_flight'] is snapshot['truncated'] is False and
                snapshot['failure_count']==snapshot['flight_count']==0 and
                snapshot['entry_count']==snapshot['scope_count']==len(fills),'overlap-view actual namespace or lookup state differs')
        expected={(main_route(position,s['view']),network(s['address'],s['source'])):s for s in fills}
        require(Counter((e['route'],e['ecs']) for e in snapshot['entries'])==Counter({k:1 for k in expected}),
                'overlap-view retained source keys crossed a namespace')
        for e in snapshot['entries']:
            key=e['route'],e['ecs'];fill=expected[key]
            selected=fill['view']==step['view'] and fill['variant']==step['variant']
            require(e['generation']==0 and e['name']==spec['name'] and e['client_source']==step['source'] and
                    e['network']==network(fill['address'],fill['peer_scope']) and e['scope_use']=='Covering' and
                    e['answer_scope']==f"Some(Reported({fill['peer_scope']}))" and e['validating'] is row['validating'] and
                    e['ttl']==120 and e['fresh'] is e['eligible'] is e['positive'] is e['need_signatures'] is
                    e['signatures_requested'] is e['stale_allowed'] is True and
                    e['unchecked'] is e['retry'] is e['negative_with_soa'] is False and e['selected'] is (selected if warm else None) and
                    (key not in charges or e['charge']==charges[key]),'overlap-view selection, proof, scope or charge differs')
            charges[key]=e['charge']
        if warm:require(snapshot['cached'] is True and snapshot['bytes']==snapshots[3]['bytes'],'overlap-view warm read missed or churned reservations')


def validate_main_controls(row, spec, role, position):
    authority=row['authority']
    require(same_record({k:v for k,v in authority.items() if k not in ('query_sha256','reply_sha256')},
                        dict(name=spec['authority']['name'],rcode=0,aa=True,ad=False,do=False,address=spec['authority']['address'],ttl=60,peer_queries=0)) and
            all(digest(authority[k]) for k in ('query_sha256','reply_sha256')),'overlap-view authority control differs')
    names=[] if role=='original' or position=='default' else [spec['fallback']['name']]+([spec['fallback']['rule_name']] if position=='native' else [])
    expected=[(view,client,name,i) for view,client in enumerate(spec['view_clients']) for i,name in enumerate(names)]
    require(len(row['route_controls'])==len(row['fallback_queries'])==len(expected),'overlap-view per-view competing route control missing')
    source='127.0.0.1' if spec['upstream_family']==4 else '::1'
    for (view,client,name,i),control,query in zip(expected,row['route_controls'],row['fallback_queries'],strict=True):
        require(same_record({k:v for k,v in control.items() if k not in ('query_sha256','reply_sha256')},
                            dict(name=name,rcode=0,aa=False,ad=False,do=True,address=spec['fallback']['address'],ttl=0,peer_queries=1,client_source=client)) and
                all(digest(control[k]) for k in ('query_sha256','reply_sha256')) and query['source']==source and
                query['name']==name and query['type']=='A' and query['ecs'] is None and query['options']==[] and
                query['rd'] is query['do'] is True and query['cd'] is False,'overlap-view actual competing route differs')
    sessions(row['fallback_connections'],row['fallback_exchanges'],row['fallback_queries'],row['transport'],source)
    snapshots=row['fallback_snapshots'];require(len(snapshots)==(len(expected) if role=='observer' else 0),'overlap-view fallback state missing')
    if snapshots:
        validate_snapshots(snapshots)
        width={'conditional':2,'native':3}[position]
        for snapshot,(view,client,name,i) in zip(snapshots,expected,strict=True):
            require(snapshot['pid']==row['process'] and snapshot['name']==name and snapshot['route']==view*width+i and
                    snapshot['event']=='publish' and snapshot['entries']==[] and snapshot['request_in_flight'] is False and
                    all(type(snapshot[k]) is int and snapshot[k]==0 for k in ('generation','bytes','entry_count','scope_count','flight_count','failure_count')),
                    'overlap-view per-view fallback namespace or zero-retention control differs')


def validate(record,role,position, *, require_current=True):
    ids=identity(record,role,position, require_current=require_current)
    if position=='legacy':
        compare_parents(record)
        return ids
    frozen = load_spec()
    profiles_seen = {(row['family'], row['kind']) for row in record['results']}
    recipes = {key: workload(frozen, *key) for key in profiles_seen}
    for row in record['results']:
        spec = recipes[row['family'], row['kind']]
        validate_main_replies(row,spec,role);validate_main_queries(row,spec,role)
        validate_main_controls(row,spec,role,position)
        sessions(row['connections'],row['encrypted_exchanges'],row['queries'],row['transport'],
                 '127.0.0.1' if spec['upstream_family']==4 else '::1')
        require(len(row['connections'])==(0 if row['transport']=='udp' else 1 if role=='original' else 4),'overlap-view session count differs')
        if role=='original':
            require(row['snapshots']==[],'overlap-view original substituted native state')
            validate_main_original(row,spec)
        else:
            require(row['retained']==[],'overlap-view native substituted original state')
            if role=='observer':validate_main_cache(row,spec,position)
            else:require(row['snapshots']==[],'overlap-view stock emitted observer state')
    return ids


def identity(record, role, position, *, require_current=True):
    assemblies = validate_identity(record, role, position, load_spec(), source_paths, runner_source, INPUT, require_current=require_current)
    if assemblies is not None:
        app = app_identity()
        assemblies = assemblies | {app['identity'].split(', ', 1)[0]: app['sha256']}
    rows = record['results']
    require([(r['transport'], r['family'], r['validating'], r['kind'], r['repeat']) for r in rows] == list(profiles(load_spec(), position)),
            'overlap-view route, upstream, input form, family, order or repeat missing')
    ids = {r['process'] for r in rows}
    require(len(ids) == len(rows) and all(type(pid) is int and pid > 0 for pid in ids), 'overlap-view process reused')
    require(len({r['anchor_sha256'] for r in rows}) == len(rows), 'overlap-view anchor reused')
    certificates = [r['certificate_sha256'] for r in rows if r['transport'] in ('dot', 'doh')]
    require(len(set(certificates)) == len(certificates), 'overlap-view certificate reused')
    for row in rows:
        validate_row_identity(row, assemblies)
    return ids


def compare_parents(record):
    identity(record, 'original', 'legacy')
    parent = json.loads((ROOT / load_spec()['parent_reference']).read_bytes())
    differences = []
    replies = 0
    for row in record['results']:
        recipe = workload(load_spec(), row['family'], row['kind'], True)
        validate_parent_replies(row, recipe, 'original')
        validate_parent_queries(row, recipe, 'original')
        validate_parent_cache(row, recipe)
        validate_controls(row, recipe, 'original', 'legacy')
        frozen, = [r for r in parent['results'] if r['transport'] == row['transport'] and r['family'] == row['family'] and
                   r['validating'] is row['validating'] and r['kind'] == 'live' and r['repeat'] == row['repeat']]
        for index, (new, old) in enumerate(zip(row['replies'], frozen['replies'], strict=True)):
            left, right = copy.deepcopy(new), copy.deepcopy(old)
            if left['ecs'] != right['ecs']:
                require(index == 0 and row['validating'] and
                        {left['ecs']['scope'], right['ecs']['scope']} <= {0, 32 if row['family'] == 4 else 128},
                        'overlap-view common original scope outside the frozen initial bounds')
                differences.append(dict(family=row['family'], repeat=row['repeat'], old=right['ecs']['scope'], new=left['ecs']['scope']))
                left['ecs']['scope'] = right['ecs']['scope']
            for value in (left, right):
                value.pop('reply_sha256')
                for rr in value['answers']:rr.pop('ttl')
            require(same_record(left, right) and
                    all(abs(a['ttl'] - b['ttl']) <= 2 for a, b in zip(new['answers'], old['answers'], strict=True)),
                    'overlap-view common original client inputs, data, flags, work or TTL differ')
            replies += 1
        def retained(rows):
            return [Counter((r['type'], r['scope'], r['address'], r['proof'], r['expired'], r['stale'], r['original_ttl'])
                            for r in records) for records in rows]
        require(retained(row['retained']) == retained(frozen['retained']), 'overlap-view common original state differs')
        require(same_record([{k: v for k, v in q.items() if k not in ('query_sha256', 'reply_sha256')}
                             for q in row['queries']],
                            [{k: v for k, v in q.items() if k not in ('query_sha256', 'reply_sha256')}
                             for q in frozen['queries']]), 'overlap-view common original peer disclosure or order differs')
    return dict(compared_original_processes=8, compared_client_replies=replies, initial_scope_differences=differences,
                result='exact client input hashes and matching typed original behavior; fresh signatures audited independently')


def comparison(captures):
    counts=Counter();profiles_count=replies=0;initial=[]
    def typed(reply):
        return {k:([{x:y for x,y in rr.items() if x!='ttl'} for rr in v] if k=='answers' else v)
                for k,v in reply.items() if k!='reply_sha256'}
    for position in load_spec()['positions']:
        for original,stock,observer in zip(*(captures[role,position]['results'] for role in ('original','stock','observer')),strict=True):
            profiles_count+=1
            if original['replies'][0]['ecs']['scope']:
                initial.append(dict(position=position,transport=original['transport'],family=original['family'],validating=original['validating'],
                                    kind=original['kind'],repeat=original['repeat'],scope=original['replies'][0]['ecs']['scope']))
            for a,b,c in zip(original['replies'],stock['replies'],observer['replies'],strict=True):
                replies+=1
                for field in ('ad','do','ecs','peer_queries'):counts[field]+=int(a[field]!=b[field])
                counts['address']+=int(a['answers'][0]['address']!=b['answers'][0]['address'])
                require(same_record(typed(b),typed(c)) and all(abs(x['ttl']-y['ttl'])<=1 for x,y in zip(b['answers'],c['answers'],strict=True)),
                        'overlap-view observer changed typed client results, TTL or work')
    return dict(schema=1,case=load_spec()['case'],schedule=load_spec()['schedule'],compared_profiles=profiles_count,compared_replies=replies,
                differences={k:v for k,v in sorted(counts.items()) if v},initial_original_private_scopes=initial,
                original_peer_queries=sum(len(r['queries']) for p in load_spec()['positions'] for r in captures['original',p]['results']),
                rust_peer_queries=sum(len(r['queries']) for p in load_spec()['positions'] for r in captures['stock',p]['results']),
                approval='pending independent review')


def validate_sockets(record,captures):
    require(record['schema']==1 and record['case']==load_spec()['case'] and record['schedule']==load_spec()['schedule'],
            'overlap-view socket campaign identity differs')
    expected=[(role,position,row) for (role,position),capture in captures.items() for row in capture['results']]
    require(len(record['observations'])==len(expected),'overlap-view actual socket observation missing')
    frozen = load_spec()
    profiles_seen = {(r['family'], r['kind'], pos == 'legacy') for _, pos, r in expected}
    recipes = {key: workload(frozen, *key) for key in profiles_seen}
    for item,(role,position,row) in zip(record['observations'],expected,strict=True):
        spec = recipes[row['family'], row['kind'], position == 'legacy']
        w = item['witness']
        require((item['role'],item['position'],item['source_commit'])==(role,position,captures[role,position]['source_commit']) and
                w['process']==row['process'] and w['raw_capture_sha256']==row['raw_capture_sha256'] and digest(w['inputs_sha256']) and
                w['selected_sources']==['127.0.0.1' if spec['upstream_family']==4 else '::1'],
                'overlap-view socket source or capture binding differs')
        require(len(w['listeners'])==2,'overlap-view socket listener missing')
        for event,name in zip(w['listeners'],('selected','fallback'),strict=True):
            key='primary' if name=='selected' else 'fallback'
            require(event==dict(event='listener-ready',peer=name,address=spec['upstream'][key],
                               port=spec['upstream'].get(key+'_port',8854),socket_family=2 if spec['upstream_family']==4 else 10,
                               protocol=row['transport']),'overlap-view actual socket family, port or protocol differs')


def evidence_paths(folder=FOLDER):
    return [folder/'inputs.json',folder/'original-legacy.json',folder/'parent-comparison.json',folder/'shared-core-controls.json',
            *[folder/f'{role}-{p}.json' for role in ('original','stock','observer') for p in load_spec()['positions']],
            folder/'comparison.json',folder/'upstream-sockets.json']


@ecs_slot()
def verify(folder=FOLDER, *, require_current=True):
    from verify_short_source_ecs import validate as validate_core
    verify_group(ROOT, evidence_paths(folder), GROUP_SHA, 'two-group/public-overlap view campaign')
    captures, ids = validated_routes(folder, RUST_SHA, validate, require_current=require_current)
    core = json.loads((folder / 'shared-core-controls.json').read_bytes())
    found = validate_core(core, 'original', 'legacy')
    require(ids.isdisjoint(found), 'overlap-view core control process reused')
    ids.update(found)
    require(compare_parents(captures['original', 'legacy']) == json.loads((folder / 'parent-comparison.json').read_bytes()),
            'overlap-view independent parent comparison differs')
    require(comparison(captures) == json.loads((folder / 'comparison.json').read_bytes()),
            'overlap-view field comparison differs')
    sockets = paired_witnesses(folder / 'upstream-sockets.json', 'observations', WITNESS_SHA,
                               require_current=require_current)
    validate_sockets(sockets, captures)
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'two-group/view overlap, upstream-family and original common trials verified.')
