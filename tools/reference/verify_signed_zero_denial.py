"""Dependency-free checks for signed scoped TTL-zero denial and retained cache state."""

from collections import Counter
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess

from compare_resolver_validation import same_record
from observe_s05_cache import validate_snapshots
from replay_resolver_service import require
from runtime_source import validate_runtime_source
from signed_zero_denial_case import ROOT, INPUT, load_spec, profiles, runner_source, source_paths
from verify_zero_coexistence import CHAIN, validate_build


FOLDER = ROOT / 'evidence/s05/signed-zero-denial'
PHASES = ['warm-trust', 'prime-broad', 'prime-disjoint', 'deny-covered', 'read-covered', 'read-disjoint']


def historical(commit, path):
    return subprocess.check_output(['git', 'show', commit + ':' + str(path)], cwd=ROOT)


def digest(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value)


def network(address, prefix):
    return str(ipaddress.ip_network((address, prefix), strict=False))


def data(name, kind, ttl, **fields):
    return dict(name=name, type=kind, ttl=ttl, count=1, **fields)


def signed(record, enabled):
    if not enabled:
        return [record]
    return [record, data(record['name'], 'RRSIG', record['ttl'], algorithm=15,
                         covered=record['type'], independently_verified=True)]


def expected_reply(row, spec, role, index, ttl):
    validating, original = row['validating'], role == 'original'
    signatures = validating or not original
    name = spec['names'][row['kind']]
    config = spec['clients'][str(row['family'])]
    answers, authority = [], []
    if index == 0:
        answers = signed(data(spec['zone'], 'DNSKEY', spec['long_ttl'], algorithm=15), signatures)
    elif index == 3:
        lifetime = 30 if original else 0
        authority = signed(data(spec['zone'], 'SOA', lifetime, minimum=0), signatures)
        if signatures:
            owner = spec['zone'] if row['kind'] == 'nxdomain' else name
            types = ['NS', 'SOA', 'RRSIG', 'NSEC', 'DNSKEY'] if row['kind'] == 'nxdomain' else ['TXT', 'RRSIG', 'NSEC']
            authority += signed(data(owner, 'NSEC', lifetime, next='zz.lab.example.com.', types=types), True)
    else:
        label = {1: 'broad', 2: 'disjoint', 4: 'refreshed', 5: 'disjoint'}[index]
        lifetime = spec['short_ttl'] if index == 1 else ttl if index == 5 else spec['long_ttl']
        answers = signed(data(name, 'A', lifetime, address=spec['answers'][label]), signatures)
    ecs = None
    if index:
        source = config['maximum'] if original and index != 5 else config['source']
        ecs = dict(address=config['disjoint' if index in (2, 5) else 'covered'], source=source,
                   scope=config['broad_scope'] if index == 1 else config['maximum'])
    work = ([8, 9, 10, 11, 12, 12] if original else [7, 15, 23, 25, 27, 27]) if validating else [1, 2, 3, 4, 5, 5]
    return dict(phase=PHASES[index], id=31000 + index,
                rcode=3 if index == 3 and row['kind'] == 'nxdomain' else 0,
                ad=validating, do=validating or not original, answers=answers, authority=authority,
                ecs=ecs, peer_queries=work[index])


def validate_replies(row, spec, role):
    require(len(row['replies']) == 6, 'signed zero-denial reply phase missing')
    for index, reply in enumerate(row['replies']):
        ttl = reply['answers'][0]['ttl'] if reply['answers'] else 0
        if index == 5:
            require(type(ttl) is int and spec['long_ttl'] - 5 <= ttl <= spec['long_ttl'],
                    'signed zero-denial live sibling TTL outside the observation bound')
        require(same_record({key: value for key, value in reply.items() if key != 'wire_sha256'},
                            expected_reply(row, spec, role, index, ttl)),
                'signed zero-denial client answer, proof, TTL, ECS, AD/DO or peer work differs')
        require(set(reply['wire_sha256']) == {'query', 'reply'} and
                all(digest(value) for value in reply['wire_sha256'].values()),
                'signed zero-denial raw client binding missing')
    config = spec['clients'][str(row['family'])]
    counts = Counter({(spec['names'][row['kind']], 'A'): 4})
    if row['validating']:
        counts.update({item: 1 if role == 'original' else 3 for item in CHAIN})
        counts[spec['zone'], 'DNSKEY'] = 2 if role == 'original' else 5
    else:
        counts[spec['zone'], 'DNSKEY'] = 1
    require(Counter((query['name'], query['type']) for query in row['queries']) == counts,
            'signed zero-denial trust-chain or leaf request count differs')
    leaf = []
    for query in row['queries']:
        require(query['source'] == '127.0.0.1' and query['rd'] is True and
                query['cd'] is row['validating'] and query['do'] is (row['validating'] or role != 'original') and
                digest(query['query_sha256']) and digest(query['reply_sha256']),
                'signed zero-denial peer flags, source or wire binding differs')
        if query['type'] == 'A':
            leaf.append(query['ecs'])
        else:
            require(query['ecs'] is None, 'signed zero-denial trust-chain request disclosed ECS')
    require(leaf == [dict(address=config[source], source=config['maximum'], scope=0)
                     for source in ('covered', 'disjoint', 'covered', 'covered')],
            'signed zero-denial peer scopes or live-sibling silence differ')


def validate_cache(row, spec):
    rows = row['snapshots']
    validate_snapshots(rows)
    require(len(rows) == 6 and [value['event'] for value in rows] == ['publish'] * 5 + ['warm'],
            'signed zero-denial publication or warm observation missing')
    config = spec['clients'][str(row['family'])]
    broad = network(config['covered'], config['broad_scope'])
    covered = network(config['covered'], config['maximum'])
    disjoint = network(config['disjoint'], config['maximum'])
    expected_scopes = [set(), {broad}, {broad, disjoint}, {disjoint}, {covered, disjoint}, {covered, disjoint}]
    for index, (snapshot, scopes) in enumerate(zip(rows, expected_scopes, strict=True)):
        require(snapshot['pid'] == row['process'] and snapshot['route'] == snapshot['generation'] == 0 and
                snapshot['name'] == (spec['zone'] if index == 0 else spec['names'][row['kind']]) and
                snapshot['entry_count'] == 1 + len(scopes) and snapshot['scope_count'] == len(scopes) and
                snapshot['failure_count'] == snapshot['flight_count'] == 0 and
                snapshot['request_in_flight'] is False, 'signed zero-denial cache attribution or accounting differs')
        require({entry['network'] for entry in snapshot['entries'] if entry['network'] is not None} == scopes,
                'signed zero-denial retained contradictory scope or lost the live sibling')
        for entry in snapshot['entries']:
            lifetime = spec['short_ttl'] if entry['network'] == broad else spec['long_ttl']
            require(entry['name'] == (spec['zone'] if entry['network'] is None else spec['names'][row['kind']]) and
                    entry['ttl'] == lifetime and entry['need_signatures'] is entry['signatures_requested'] is True and
                    entry['validating'] is row['validating'] and entry['unchecked'] is False and
                    entry['negative_with_soa'] is False and entry['retry'] is False and entry['eligible'] is True,
                    'signed zero-denial cached data, proof capability or lifetime differs')
        if index == 5:
            selected, = [entry for entry in snapshot['entries'] if entry['selected'] is True]
            require(selected['network'] == disjoint, 'signed zero-denial warm read selected the wrong sibling')


def validate_original_cache(row, spec):
    snapshots = row['retained']
    require(len(snapshots) == 6 and snapshots[0] == [], 'original signed zero-denial state observation missing')
    config = spec['clients'][str(row['family'])]
    broad = network(config['covered'], config['broad_scope'])
    covered = network(config['covered'], config['maximum'])
    disjoint = network(config['disjoint'], config['maximum'])
    for index, records in enumerate(snapshots[1:], 1):
        expected = {broad: 'broad'}
        if index >= 2:
            expected[disjoint] = 'disjoint'
        if index >= 3:
            expected[covered] = None if index == 3 else 'refreshed'
        require(len(records) == len(expected) and {record['scope'] for record in records} == set(expected),
                'original signed zero-denial retained scopes differ')
        for record in records:
            label = expected[record['scope']]
            negative = label is None
            expired = negative or label == 'broad' and index >= 3
            require(record['type'] == 'A' and record['address'] == (None if negative else spec['answers'][label]) and
                    record['expired'] is record['stale'] is expired and
                    record['proof'] == ('Unknown' if negative else 'Secure' if row['validating'] else 'Disabled') and
                    record['original_ttl'] == (0 if negative else 1 if label == 'broad' else 60),
                    'original signed zero-denial address, proof or expiry attribution differs')
            if expired:
                require(record['ttl'] == 30, 'original expired-record display TTL differs')
            else:
                require(type(record['ttl']) is int and 1 <= record['ttl'] <= record['original_ttl'],
                        'original signed zero-denial live record TTL differs')
            require(record['special'] == ('NegativeCache' if negative else None) and
                    record['special_rcode'] == (('NxDomain' if row['kind'] == 'nxdomain' else 'NoError') if negative else None) and
                    record['soa_ttl'] == (30 if negative else None) and
                    record['soa_minimum'] == (0 if negative else None),
                    'original signed zero-denial negative-cache metadata differs')


def validate(record, role):
    spec, commit = load_spec(), record['source_commit']
    require(record['schema'] == 1 and record['case'] == spec['case'] and
            record['schedule'] == spec['schedule'] and record['role'] == role,
            'signed zero-denial case or role differs')
    require(set(record['source_sha256']) == set(source_paths(commit)) and
            all(digest == hashlib.sha256(historical(commit, path)).hexdigest()
                for path, digest in record['source_sha256'].items()) and
            record['source_sha256'][INPUT] == hashlib.sha256((ROOT / INPUT).read_bytes()).hexdigest(),
            'signed zero-denial source or independent fixture differs')
    require(record['tools'] == dict(dnspython='2.9.2', cryptography='51.0.1', h2='4.3.0'),
            'signed zero-denial development tools differ')
    if role == 'original':
        require(record['sdk'] == '10.0.405' and digest(record['runner_sha256']) and
                record['runner_overlay_sha256'] == hashlib.sha256(runner_source(historical(
                    commit, 'tools/reference/ResolverValidation/Program.cs').decode()).encode()).hexdigest() and
                record['observer_sha256'] == hashlib.sha256(historical(
                    commit, 'tools/reference/signed_zero_denial_original.cs')).hexdigest(),
                'signed zero-denial original runner or observer differs')
        baseline = json.loads((ROOT / 'evidence/s05/resolver-validation-ecs-reference.json').read_bytes())
        assemblies = {entry['identity'].split(', ', 1)[0]: entry['sha256']
                      for entry in baseline['provenance']['assemblies']}
    else:
        validate_runtime_source(record['runtime_source'], ROOT, commit)
        validate_build(record, role)
        assemblies = None
    rows = record['results']
    require([(r['family'], r['validating'], r['kind'], r['repeat']) for r in rows] == list(profiles(spec)),
            'signed zero-denial profile or repeat missing')
    ids = {row['process'] for row in rows}
    require(len(ids) == len(rows) == 16 and all(type(pid) is int and pid > 0 for pid in ids),
            'signed zero-denial process reused')
    for row in rows:
        require(row['fixture_chain_verified'] is True and row['loaded_assemblies'] == assemblies and
                row['authority'] == dict(rcode=0, aa=True, address=spec['authority']['address'], peer_queries=0) and
                re.fullmatch(r'net:\[\d+\]', row['namespace']) and
                re.fullmatch(r'net:\[\d+\]', row['outer_namespace']) and
                row['namespace'] != row['outer_namespace'] and row['interfaces'] == ['lo'] and
                digest(row['anchor_sha256']) and digest(row['raw_capture_sha256']),
                'signed zero-denial fixture, authority, isolation or identity differs')
        validate_replies(row, spec, role)
        if role == 'original':
            require(row['snapshots'] == [], 'original substituted native cache snapshots')
            validate_original_cache(row, spec)
        else:
            require(row['retained'] == [], 'Rust substituted original cache snapshots')
            if role == 'stock':
                require(row['snapshots'] == [], 'stock emitted cache snapshots')
            else:
                validate_cache(row, spec)
    return ids


def comparison(original, stock):
    spec, counts, maximum_delta = load_spec(), Counter(), 0
    for left, right in zip(original['results'], stock['results'], strict=True):
        require([left[key] for key in ('family', 'validating', 'kind', 'repeat')] ==
                [right[key] for key in ('family', 'validating', 'kind', 'repeat')],
                'signed zero-denial comparison profile differs')
        for index, (reference, candidate) in enumerate(zip(left['replies'], right['replies'], strict=True)):
            require(all(reference[key] == candidate[key] for key in ('id', 'phase', 'rcode', 'ad')),
                    'signed zero-denial response identity, RCODE or AD differs')
            changed = {key for key in ('do', 'ecs', 'answers', 'authority', 'peer_queries')
                       if reference[key] != candidate[key]}
            # Compare positive RRset content after a bounded same-answer age adjustment.
            if index != 3:
                reference_ttl, candidate_ttl = reference['answers'][0]['ttl'], candidate['answers'][0]['ttl']
                maximum_delta = max(maximum_delta, abs(reference_ttl - candidate_ttl))
                require(abs(reference_ttl - candidate_ttl) <= 2, 'signed zero-denial positive TTL age bound exceeded')
                adjusted = [{**entry, 'ttl': candidate_ttl} for entry in reference['answers']]
                if adjusted == candidate['answers']:
                    changed.discard('answers')
            expected = {'ecs'} if index in (1, 2, 3, 4) else set()
            if index == 3:
                expected.add('authority')
            if left['validating']:
                expected.add('peer_queries')
            else:
                expected.add('do')
                if index != 3:
                    expected.add('answers')
            require(changed == expected, 'signed zero-denial comparison has an unexpected or missing difference')
            counts.update(changed)
    return dict(schema=1, case=spec['case'], schedule=spec['schedule'], profiles=16,
                compared_resolver_replies=96, matched_authority_controls=16,
                differences=dict(sorted(counts.items())), maximum_positive_ttl_delta=maximum_delta,
                original_peer_queries=sum(len(row['queries']) for row in original['results']),
                rust_peer_queries=sum(len(row['queries']) for row in stock['results']),
                approval='pending independent review')


def verify(folder=FOLDER):
    ids, records = set(), {}
    for role in ('original', 'stock', 'observer'):
        record = json.loads((folder / (role + '.json')).read_bytes())
        observed = validate(record, role)
        require(ids.isdisjoint(observed), 'signed zero-denial process reused across executables')
        ids.update(observed)
        records[role] = record
    require(records['stock']['daemon_sha256'] != records['observer']['daemon_sha256'],
            'signed zero-denial observer substituted for stock')
    for stock, observer in zip(records['stock']['results'], records['observer']['results'], strict=True):
        for index, (left, right) in enumerate(zip(stock['replies'], observer['replies'], strict=True)):
            a, b = {key: value for key, value in left.items() if key != 'wire_sha256'}, \
                   {key: value for key, value in right.items() if key != 'wire_sha256'}
            if index == 5:
                ttl = b['answers'][0]['ttl']
                require(abs(a['answers'][0]['ttl'] - ttl) <= 2, 'signed zero-denial observer TTL differs')
                a['answers'] = [{**entry, 'ttl': ttl} for entry in a['answers']]
            require(a == b, 'signed zero-denial observer changed client or peer work')
    require(json.loads((folder / 'comparison.json').read_bytes()) == comparison(records['original'], records['stock']),
            'signed zero-denial comparison summary differs')
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'signed scoped zero-denial processes verified; independent review remains open.')
