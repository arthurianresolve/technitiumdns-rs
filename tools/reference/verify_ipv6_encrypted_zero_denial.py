"""Verify native IPv6 encrypted denial trials and fresh common-input originals."""

from collections import Counter
import copy
import hashlib
import json

import ipv6_encrypted_zero_denial_case as case
import verify_encrypted_zero_denial as shared
from compare_resolver_validation import same_record
from paired_rust_reports import candidates
from replay_resolver_service import require
from reviewed_evidence import verify_group

ROOT = case.ROOT
FOLDER = ROOT / 'evidence/s05/ipv6-encrypted-zero-denial'
GROUP_SHA = '7a428243fe6443b9b485297a2df10b7248127d870ffbe2a38edfe6d2b94672e8'


def compare_originals(record, parent, *, ipv6=False):
    """Keep client inputs independent; only IPv6 peer sources change in the extension."""
    count = maximum_delta = 0
    require(len(record['results']) == len(parent['results']) == 32, 'IPv6 denial common profiles missing')
    for row, frozen in zip(record['results'], parent['results'], strict=True):
        require(all(row[k] == frozen[k] for k in ('transport', 'family', 'validating', 'kind', 'repeat')) and
                row['loaded_assemblies'] == frozen['loaded_assemblies'], 'IPv6 denial common original identity differs')
        for new, old in zip(row['replies'], frozen['replies'], strict=True):
            require(new['wire_sha256']['query'] == old['wire_sha256']['query'],
                    'IPv6 denial common client input bytes differ')
            left, right = copy.deepcopy(new), copy.deepcopy(old)
            for section in ('answers', 'authority'):
                require(len(left[section]) == len(right[section]), 'IPv6 denial common RRset count differs')
                for a, b in zip(left[section], right[section], strict=True):
                    delta = abs(a['ttl'] - b['ttl'])
                    require(delta <= 2, 'IPv6 denial common original TTL outside bound')
                    maximum_delta = max(maximum_delta, delta)
                    a.pop('ttl'); b.pop('ttl')
            left.pop('wire_sha256'); right.pop('wire_sha256')
            require(same_record(left, right), 'IPv6 denial common original client behavior differs')
            count += 1
        def queries(rows):
            return [{k: v for k, v in q.items() if k not in ('query_sha256', 'reply_sha256', 'source')}
                    for q in rows]
        require(same_record(queries(row['queries']), queries(frozen['queries'])),
                'IPv6 denial common original peer disclosure or work differs')
        require(all(q['source'] == ('::1' if ipv6 else '127.0.0.1') for q in row['queries']),
                'IPv6 denial common original packet source differs')
        def state(rows):
            return [Counter(json.dumps({k: v for k, v in r.items() if k != 'ttl'}, sort_keys=True)
                            for r in snapshot) for snapshot in rows]
        require(state(row['retained']) == state(frozen['retained']), 'IPv6 denial common retained original state differs')
    return dict(processes=32, client_replies=count, maximum_client_ttl_delta=maximum_delta,
                result='identical client inputs and matching typed original behavior, state and peer work')


def physical(row):
    expected = [dict(peer=name, address='::1', port=port, socket_family=10, protocol=row['transport'])
                for name, port in (('selected', 8854), ('fallback', 8855))]
    require(row['physical_upstreams'] == expected, 'IPv6 denial physical listener family or endpoint differs')
    require(all(q['source'] == '::1' for q in row['queries'] + row['fallback_queries']) and
            all(c['source'] == '::1' for c in row['connections'] + row['fallback_connections']),
            'IPv6 denial actual outbound packet or connection source differs')


def evidence_paths(folder=FOLDER):
    return [folder / 'inputs.json', *[folder / f'control-{p}.json' for p in case.load_spec()['positions']],
            *[folder / f'{role}-{p}.json' for role in ('original', 'stock', 'observer') for p in case.load_spec()['positions']],
            folder / 'parent-comparison.json', folder / 'comparison.json']


def parents(controls, records):
    result = []
    for position in case.load_spec()['positions']:
        frozen = json.loads((ROOT / case.load_spec()['parent_originals'][position]['path']).read_bytes())
        result.append(dict(position=position,
                           ipv4_common=compare_originals(controls[position], frozen),
                           ipv6_extension=compare_originals(records['original', position], controls[position], ipv6=True)))
    return dict(schema=1, schedule=case.load_spec()['schedule'], comparisons=result)


def rust_reports(folder, *, require_current):
    return candidates(folder, {
        '608c18b5': '12e1c0eb954187ec82dab253b4e973faa02b689a98fa8884e1c27729beeb1413',
        'd91aae8d': '2d0cd6ce0eebd59d154fadd08d807601feccdbebd7b07dbf0501eaf9fd335c9a',
        'a7330b6f': '69708f7f5bf388bda01ec586b0b36f43ea3e3fa230c2102d4dc59ebb4455126b',
        '0ffdc971': '002ec4e28fc5ee98d101c401f1f4b436758924886bb1e84547e948e1f6bc0dc7',
        'b142287c': '4ad46589cef2437a1a9e28c3349fb5b5b9ec6af44d0932a86948d7c85b746b8a',
    'ee75756b': '091e033df8717193365766da4172a5784e38b5d44e194aa4a77a62979de83466',
    }, require_current=require_current, positions=case.load_spec()['positions'])


def verify(folder=FOLDER, *, require_current=True):
    verify_group(ROOT, evidence_paths(folder), GROUP_SHA, 'IPv6 encrypted signed-denial extension')
    rust = rust_reports(folder, require_current=require_current)
    records, controls, ids, anchors, certificates = {}, {}, set(), set(), set()
    for position in case.load_spec()['positions']:
        control = json.loads((folder / f'control-{position}.json').read_bytes())
        found = shared.validate(control, 'original', position, require_current=require_current)
        require(ids.isdisjoint(found), 'IPv6 denial original control process reused')
        ids.update(found); controls[position] = control
    for role in ('original', 'stock', 'observer'):
        for position in case.load_spec()['positions']:
            record = (json.loads((folder / f'original-{position}.json').read_bytes())
                      if role == 'original' else rust[f'{role}-{position}'])
            found = shared.validate(record, role, position, case, require_current=require_current)
            require(ids.isdisjoint(found), 'IPv6 denial process reused across builds or profiles')
            ids.update(found); records[role, position] = record
            for row in record['results']:
                physical(row)
                require(row['anchor_sha256'] not in anchors and row['certificate_sha256'] not in certificates,
                        'IPv6 denial reused fixture trust material')
                anchors.add(row['anchor_sha256']); certificates.add(row['certificate_sha256'])
    require(parents(controls, records) == json.loads((folder / 'parent-comparison.json').read_bytes()),
            'IPv6 denial independent parent comparison differs')
    require(shared.comparison(records, case) == json.loads((folder / 'comparison.json').read_bytes()),
            'IPv6 denial field comparison differs')
    for position in case.load_spec()['positions']:
        validate_candidates(records['original', position], records['stock', position], records['observer', position])
    return len(ids)


def validate_candidates(original, stock, observer):
    require(stock['daemon_sha256'] != observer['daemon_sha256'], 'IPv6 denial observer replaced stock')
    for reference, left, right in zip(original['results'], stock['results'], observer['results'], strict=True):
        for frozen, a, b in zip(reference['replies'], left['replies'], right['replies'], strict=True):
            require(a['wire_sha256']['query'] == b['wire_sha256']['query'] == frozen['wire_sha256']['query'],
                    'IPv6 denial candidate changed independent original client input bytes')
            def typed(reply):
                return {k: ([{x: y for x, y in rr.items() if x != 'ttl'} for rr in v]
                            if k in ('answers', 'authority') else v)
                        for k, v in reply.items() if k != 'wire_sha256'}
            require(same_record(typed(a), typed(b)) and all(abs(x['ttl'] - y['ttl']) <= 2
                    for section in ('answers', 'authority') for x, y in zip(a[section], b[section], strict=True)),
                    'IPv6 denial observer changed client results, work or TTL')


if __name__ == '__main__':
    print(verify(), 'IPv6 encrypted denial and fresh original common-input processes verified.')
