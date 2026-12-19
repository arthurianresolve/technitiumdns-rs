"""S06. Check client replies, upstream attribution and single-edit impact together."""
import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

from compare_authority import ROOT, paired, provenance, read_rows, response, write_review
from compare_policy_lists import require
from replay_authority import RD, query
from replay_native_routes import (ADDRESS, ADDRESSES, APEX, CASE, CLIENTS, EDIT, EXACT, FIRST,
                                  MODES, NAMES, ORDERS, PREFIXES, cases)

FROZEN = ROOT / 'evidence/s06/native-routes-reference.json'
DIGEST = '997252de7a365262884a5a7b8e7f3fe2b4bf883a2ee25cd7d3ebd73fc8c5d6ed'


def check_route(mode, client, name):
    """Expected winning target and, when applicable, the original app rule."""
    if mode == 'fallback':
        return 'fallback', None
    if mode != 'control' and name != NAMES[0]:
        if name == EXACT and mode in ('local', 'edited'):
            return None, None
        return ('alternate' if mode == 'rerouted' else 'native'), None
    if client == CLIENTS[1]:
        return 'default', '*'
    return {EXACT: ('exact', EXACT), 'y.' + APEX: ('wildcard', '*.' + APEX)}.get(name, ('catchall', '*'))


def observed_do(event, name):
    # Match the entire request, including the empty OPT. Only ID and DO vary.
    wire = bytes.fromhex(event['query_hex'])
    ident = int.from_bytes(wire[:2], 'big')
    for bit in (False, True):
        if wire == query(ident, name, 1, RD, dnssec_ok=bit):
            return bit
    raise ValueError(f'{name} unexpected upstream query')


def normalize(rows, original=False):
    """Keep every cold observation. Fold a warm row only after a complete comparison."""
    result = []
    for ident, (row, context) in enumerate(zip(rows, cases(), strict=True), FIRST - 1):
        order, mode, client, name, phase = context
        require((row['id'], row['case_id']) == (ident, CASE)
                and tuple(row[k] for k in ('order', 'mode', 'client', 'name', 'phase')) == context
                and bytes.fromhex(row['query_hex'])[:2] == ident.to_bytes(2, 'big'),
                f'{ident} order, input or context drift')
        peer, rule = check_route(mode, client, name)
        address = EDIT if not peer and mode == 'edited' else ADDRESS
        flags = '8180' if peer else '8580'
        require(response(row, name, 1, RD) ==
                [flags, [f'{name}. 60 IN A {address}'], [], ['OPT 1232']], f'{ident} client reply drift')
        events = row['upstream']
        require(len(events) <= 1, f'{ident} extra upstream')
        for event in events:
            # Observe the original independently. Enforce the Rust policy on replay.
            bit = observed_do(event, name) if original else True
            require(event['peer'] in ADDRESSES and response(event, name, 1, RD, dnssec_ok=bit) ==
                    ['8180', [f'{name}. 60 IN A {ADDRESS}'], [], []], f'{ident} upstream drift')
        # Client IDs differ across variants and are checked above. Compare
        # every other byte, even when the semantic records are equivalent.
        digest = hashlib.sha256(bytes.fromhex(row['response_hex'])[2:]).hexdigest()
        if original:
            shadow = PREFIXES[CLIENTS.index(client)]
            app = [dict(peer=peer, rule=rule, shadow=shadow)] if rule else []
            require(row['app'] == app, f'{ident} original app or view drift')
            require(row['dispatch_ids'] == ([ident] if peer else []), f'{ident} resolver dispatch drift')
            require(row['cache_before'] == (ADDRESS if phase == 'warm' and peer else None)
                    and row['cache_after'] == (ADDRESS if peer else None), f'{ident} original cache drift')
        if phase == 'warm':
            require(not events and digest == result[-1]['reply_sha256'], f'{ident} warm traffic or reply drift')
            continue
        observed = events[0]['peer'] if events else None
        item = dict(id=ident, order=order, mode=mode, client=client, name=name, peer=observed,
                    flags=flags, address=address, reply_sha256=digest)
        if original:
            item.update(app=row['app'], dispatch=len(row['dispatch_ids']), cached=row['cache_after'])
        result.append(item)
    return result


def impact(before, after):
    """Each context is one decision, even if its answer and peer both changed."""
    require(before.keys() == after.keys(), 'different impact corpus')
    counts = dict(changed=0, unchanged=0, unknown=0, route=0, answer=0, newly_allowed=0, newly_blocked=0)
    for context, left in before.items():
        right = after[context]
        if None in context:
            require(left is None and right is None, 'incomplete context was executed')
            counts['unknown'] += 1
            continue
        route = left['peer'] != right['peer']
        answer = left['reply_sha256'] != right['reply_sha256']
        counts['route'] += int(route)
        counts['answer'] += int(answer)
        counts['changed' if route or answer else 'unchanged'] += 1
        # This native matrix contains only positive A replies and no filter edits.
        require(left['flags'] in ('8180', '8580') and right['flags'] in ('8180', '8580'),
                'unexpected policy result')
    return counts


def summarize(rows):
    require(len(rows) == 81 and rows[0]['peer'] == 'fallback', 'missing fallback or route pair')
    samples = {}
    for item in rows[1:]:
        key = item['order'], item['mode']
        # Missing client or listener inputs remain unevaluated, as in S04.
        group = samples.setdefault(key, {(None, 'udp', EXACT): None, (CLIENTS[0], None, EXACT): None})
        context = item['client'], 'udp', item['name']
        require(context not in group, 'duplicate decision')
        group[context] = item
    for order, mode in product(ORDERS, MODES):
        require(len(samples[order, mode]) == 10, 'incomplete impact corpus')
    stable = [impact(samples[ORDERS[0], mode], samples[ORDERS[1], mode]) for mode in MODES]
    require(all(x['unchanged'] == 8 and x['unknown'] == 2 for x in stable), 'rule order changed outcome')
    changes = {}
    for first, last, route, answer in [('native', 'rerouted', 6, 0), ('native', 'local', 2, 2),
                                       ('local', 'edited', 0, 2)]:
        for order in ORDERS:
            counts = impact(samples[order, first], samples[order, last])
            require((counts['route'], counts['answer'], counts['changed'], counts['unknown'])
                    == (route, answer, max(route, answer), 2), f'{first} to {last} attribution drift')
        changes[f'{first} to {last}'] = counts
    return dict(order_reversal=stable[0], **changes)


def capture(rows):
    pairs = normalize(rows, original=True)
    for row in pairs:
        peer, _ = check_route(row['mode'], row['client'], row['name'])
        require(row['peer'] == peer, f"{row['id']} app or zone and observed peer disagree")
    # Retain per-exchange observations in the private paired review. A changed
    # bit in only one process must fail paired() even if client replies agree.
    upstream_do = [dict(id=row['id'], peer=event['peer'], do=observed_do(event, row['name']))
                   for row in rows for event in row['upstream']]
    return dict(pairs=pairs, impact=summarize(pairs), upstream_do=upstream_do)


def verify():
    data = FROZEN.read_bytes()
    require(hashlib.sha256(data).hexdigest() == DIGEST, 'native route reference digest changed')
    report = json.loads(data)
    require(report['provenance'] == provenance('NativeRoutes') and report['runs'] == 2,
            'native routing provenance drift')
    baseline = report['cases']
    require(summarize(baseline['pairs']) == baseline['impact'], 'inconsistent impact summary')
    return baseline


def verify_upstream_do(report):
    # Rebuild the private paired review from the frozen client observations
    # and the per-query fields emitted by the original-only capture job.
    original = report['original_observation']
    baseline = verify()
    events = original['upstream_do']
    expected = [dict(id=row['id'], peer=row['peer'], do=False)
                for row in baseline['pairs'] if row['peer']]
    require(events == expected and all(row['do'] is False for row in events),
            'original upstream DO, exchange or peer drift')
    candidate = report['candidate']
    require(Counter(row['peer'] for row in events) == candidate['peer_query_counts']
            and len(events) == candidate['outbound_peer_queries'] == candidate['outbound_queries_with_do'] == 73,
            'native route candidate peer totals differ')
    baseline['upstream_do'] = events
    review = dict(provenance=provenance('NativeRoutes'), runs=2, cases=baseline)
    digest = hashlib.sha256((json.dumps(review, indent=2) + '\n').encode()).hexdigest()
    require(digest == original['review_sha256'] ==
            '9026f3dab48d810765cdc3064eba4636edffd898e71f095581d2c400fa1c43e1',
            'paired route review digest drift')


def match(baseline, actual):
    expected = baseline['pairs']
    for original, row in zip(expected, actual, strict=True):
        common = {k: v for k, v in original.items() if k not in ('app', 'dispatch', 'cached')}
        require(row == common, f"{original['id']} native peer, answer or context drift")
    require(summarize(actual) == baseline['impact'], 'native decision impact drift')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['capture', 'compare'])
    parser.add_argument('path', type=Path)
    args = parser.parse_args()
    if args.action == 'capture':
        write_review(args.path, paired(args.path, 'NativeRoutes', capture))
    else:
        match(verify(), normalize(read_rows(args.path)))
        print('S06 matched fallback and 80 cold/warm pairs, all target changes and local edits.')
