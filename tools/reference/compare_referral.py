"""S06-REFERRAL-001. Pair native authority and recursion outcomes, including known differences."""
import argparse
import hashlib
import json
from pathlib import Path

from compare_authority import ROOT, paired, provenance, read_rows, response, write_review
from compare_policy_lists import require
from replay_referral import (CASE, CHILD, CHILD_IP, CLIENTS, CUT, FIRST, FWD, GLUE,
                              HOST, OUTSIDE, PEERS, RD, cases)

FROZEN = ROOT / 'evidence/s06/referral-reference.json'
DIGEST = '8715c87538ee2f6e5d142c1201410b3291b5c98d932c2251fd8b73361dcadaa0'
DIRECT = (46013, 46014)
REFUSED = {46007: '8085', 46008: '8085', 46023: '8005', 46024: '8005', 46031: '8105', 46032: '8105'}


def referral(bits):
    return [bits, [], [f'{CUT}. 60 IN NS {GLUE}.'], [f'{GLUE}. 60 IN A {CHILD_IP}', 'OPT 1232']]


def normalize(rows, original=False):
    results = []
    for ident, (row, context) in enumerate(zip(rows, cases(), strict=True), FIRST):
        client, rd, name, phase = context
        require((row['id'], row['case_id']) == (ident, CASE) and row['rd'] is rd
                and (row['client'], row['name'], row['phase']) == (client, name, phase)
                and bytes.fromhex(row['query_hex'])[:2] == ident.to_bytes(2, 'big'),
                f'{ident} referral context drift')
        reply = response(row, name, 1, RD if rd else 0)
        peers = []
        for event in row['upstream']:
            peer = event['peer']
            child = peer == 'child'
            require(peer in PEERS and response(event, name, 1, 0 if child else RD,
                                               dnssec_ok=not original and not child) ==
                    ['8400' if child else '8180', [f'{name}. 60 IN A {PEERS[peer]}'], [], []],
                    f'{ident} upstream reply drift')
            peers.append(peer)
        item = dict(id=ident, client=client, rd=rd, name=name, phase=phase, reply=reply, peers=peers)
        if original:
            item.update(dispatch_ids=row['dispatch_ids'], cache_before=row['cache_before'],
                        cache_after=row['cache_after'])
        results.append(item)
    return results


def validate(rows):
    for ident, (item, context) in enumerate(zip(rows, cases(), strict=True), FIRST):
        client, rd, name, phase = context
        permit = client == CLIENTS[0]
        recursive = rd and permit
        # The pinned native FWD path resolves even without RD or permission.
        peer = {FWD: 'native', OUTSIDE: 'default' if recursive else None,
                CHILD: 'child' if recursive else None, HOST: None}[name]
        address = PEERS.get(peer)
        flags = 0x8000 | (RD if rd else 0) | (0x80 if permit else 0)
        if peer:
            bits = '8080' if not rd and phase == 'repeat' else '8180'
            reply = [bits, [f'{name}. 60 IN A {address}'], [], ['OPT 1232']]
        elif name == HOST:
            reply = [f'{flags | 0x400:04x}', [f'{name}. 60 IN A 192.0.2.2'], [], ['OPT 1232']]
        elif name == CHILD:
            reply = referral('8100' if rd else '8000')
        else:
            reply = [f'{flags | 5:04x}', [], [], ['OPT 1232']]
        expected = dict(id=ident, client=client, rd=rd, name=name, phase=phase, reply=reply,
                        peers=[peer] if peer and phase == 'cold' else [], dispatch_ids=[ident] if peer else [],
                        cache_before=address if phase == 'repeat' else None, cache_after=address)
        require(item == expected, f'{ident} original delegation, client, dispatch or cache drift')


def capture(rows):
    results = normalize(rows, original=True)
    validate(results)
    return results


def verify():
    data = FROZEN.read_bytes()
    require(hashlib.sha256(data).hexdigest() == DIGEST, 'referral reference changed')
    report = json.loads(data)
    require(report['provenance'] == provenance('Referral') and report['runs'] == 2,
            'referral provenance drift')
    validate(report['cases'])
    return report['cases']


def expected(original, *, bound):
    item = {k: v for k, v in original.items() if k not in ('dispatch_ids', 'cache_before', 'cache_after')}
    ident = item['id']
    if not bound and ident in DIRECT:
        return dict(item, reply=referral('8180'), peers=[])
    if ident in REFUSED:
        return dict(item, reply=[REFUSED[ident], [], [], ['OPT 1232']], peers=[])
    return item


def match(reference, actual, *, bound):
    for original, row in zip(reference, actual, strict=True):
        require(row == expected(original, bound=bound),
                f"{original['id']} unreviewed referral or permission result ({bound=})")


def compare_profiles(reference, rows):
    size = len(reference)
    require(len(rows) == 2 * size, 'expected both complete referral profiles')
    for bound, profile in ((False, rows[:size]), (True, rows[size:])):
        require(all(row.get('bound') is bound for row in profile), 'referral binding profile drift')
        match(reference, normalize(profile), bound=bound)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['capture', 'compare'])
    parser.add_argument('path', type=Path)
    args = parser.parse_args()
    if args.action == 'capture':
        write_review(args.path, paired(args.path, 'Referral', capture))
    else:
        compare_profiles(verify(), read_rows(args.path))
        print('S06 unbound view checked 24 matches, six stricter refusals and two direct referrals.')
        print('S06 bound view checked 26 matches including child lookup and repeat, six stricter refusals.')
