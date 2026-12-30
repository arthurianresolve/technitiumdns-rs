"""Dependency-free checks for signed scoped TTL-zero denial and retained cache state."""

from collections import Counter
import gzip
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import struct
import subprocess

from committed_sources import source_digests
from compare_resolver_validation import same_record
from paired_rust_reports import candidates
from observe_s05_cache import validate_snapshots
from policy_report_wire import record_sections, read_name
from replay_native_ecs_private import parse_ecs_option
from replay_resolver_service import require
from reviewed_evidence import verify_group
from runtime_qualification import qualify_runtime_source as validate_runtime_source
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
        require(query['source'] == spec.get('peer_source', '127.0.0.1') and query['rd'] is True and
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
        counters = ('pid', 'route', 'generation', 'entry_count', 'scope_count', 'failure_count', 'flight_count', 'bytes')
        require(all(type(snapshot[key]) is int for key in counters) and
                snapshot['pid'] == row['process'] and snapshot['route'] == snapshot['generation'] == 0 and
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
            require(type(record['ttl']) is type(record['original_ttl']) is int and
                    (not negative or type(record['soa_ttl']) is type(record['soa_minimum']) is int) and
                    record['type'] == 'A' and record['address'] == (None if negative else spec['answers'][label]) and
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


def validate(record, role, *, require_current=True):
    spec, commit = load_spec(), record['source_commit']
    require(record['schema'] == 1 and record['case'] == spec['case'] and
            record['schedule'] == spec['schedule'] and record['role'] == role,
            'signed zero-denial case or role differs')
    require(record['source_sha256'] == source_digests(ROOT, commit, source_paths(commit)) and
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
        validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
        validate_build(record, role, require_current=require_current)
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


def verify_raw_trial(row, folder, role):
    raw = folder / 'raw.jsonl'
    require(hashlib.sha256(raw.read_bytes()).hexdigest() == row['raw_capture_sha256'],
            'signed zero-denial raw capture digest differs')
    events = [json.loads(line) for line in raw.read_text().splitlines()]
    clients = [event for event in events if event['event'] == 'client-exchange']
    peers = [event for event in events if event['event'] == 'peer-exchange']
    require(len(clients) == len(row['replies']) == 6 and len(peers) == len(row['queries']),
            'signed zero-denial retained raw exchange coverage differs')
    numbers = dict(A=1, SOA=6, RRSIG=46, NSEC=47, DNSKEY=48)
    for event, reply in zip(clients, row['replies'], strict=True):
        query, wire = (bytes.fromhex(event[key]) for key in ('query_hex', 'response_hex'))
        require(event['phase'] == reply['phase'] and
                all(hashlib.sha256(value).hexdigest() == reply['wire_sha256'][key]
                    for key, value in (('query', query), ('reply', wire))),
                'signed zero-denial normalized client differs from retained raw bytes')
        _, _, query_extra = record_sections(query)
        ident, flags, questions, answers, authority, extra = struct.unpack_from('!6H', wire)
        require(struct.unpack_from('!6H', query) == (reply['id'], 0x100, 1, 0, 0, 1) and
                ident == reply['id'] and flags == (0x81a0 if row['validating'] else 0x8180) | reply['rcode'] and
                questions == 1 and answers == len(reply['answers']) and authority == len(reply['authority']) and
                extra == len(query_extra) == 1 and query_extra[0].ttl == 0x8000,
                'signed zero-denial raw query or response header differs')
        raw_answers, raw_authority, raw_extra = record_sections(wire)
        require(len(raw_extra) == 1 and raw_extra[0].kind == 41 and raw_extra[0].dns_class == 1232 and
                raw_extra[0].ttl == (0x8000 if reply['do'] else 0), 'signed zero-denial raw response DO differs')
        ecs = parse_ecs_option(raw_extra[0].data)
        if ecs is not None:
            ecs.pop('family')
        require(ecs == reply['ecs'], 'signed zero-denial raw ECS differs')
        for observed, normalized in zip(raw_answers + raw_authority,
                                        reply['answers'] + reply['authority'], strict=True):
            require(observed.owner == normalized['name'].rstrip('.') and observed.dns_class == 1 and
                    observed.kind == numbers[normalized['type']] and observed.ttl == normalized['ttl'],
                    'signed zero-denial normalized RRset identity or TTL differs from raw data')
            if observed.kind == 1:
                require(str(ipaddress.IPv4Address(observed.data)) == normalized['address'],
                        'signed zero-denial raw address differs')
            elif observed.kind == 48:
                require(observed.data[3] == normalized['algorithm'], 'signed zero-denial raw DNSKEY algorithm differs')
            elif observed.kind == 46:
                require(struct.unpack_from('!HB', observed.data) ==
                        (numbers[normalized['covered']], normalized['algorithm']),
                        'signed zero-denial raw signature identity differs')
            elif observed.kind == 6:
                require(int.from_bytes(observed.data[-4:], 'big') == normalized['minimum'],
                        'signed zero-denial raw SOA minimum differs')
    for event, query in zip(peers, row['queries'], strict=True):
        request, response = (bytes.fromhex(event[key]) for key in ('query_hex', 'response_hex'))
        require(request[:2] == response[:2] and
                hashlib.sha256(request).hexdigest() == query['query_sha256'] and
                hashlib.sha256(response).hexdigest() == query['reply_sha256'],
                'signed zero-denial retained peer exchange differs')
        name, end = read_name(request, 12)
        expected_type = 1 if query['type'] == 'A' else 48 if query['type'] == 'DNSKEY' else 43
        require(name == query['name'].rstrip('.') and request[end:end + 4] == struct.pack('!HH', expected_type, 1),
                'signed zero-denial raw peer question differs')
    if role == 'original':
        identity, = [event['value'] for event in events if event['event'] == 'identity']
        require(identity['process'] == row['process'] and
                {entry['identity'].split(', ', 1)[0]: entry['sha256'] for entry in identity['assemblies']} ==
                row['loaded_assemblies'] and
                [event['value'] for event in events if event['event'] == 'cache-snapshot'] == row['retained'],
                'signed zero-denial original raw identity or snapshots differ')
    else:
        path = folder / 'snapshots.jsonl'
        require(([json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []) ==
                row['snapshots'], 'signed zero-denial native raw snapshots differ')


def rust_reports(folder, *, require_current):
    return candidates(folder, {
        '608c18b5': 'acbca6205e1d8cba3d105bece44ff4210673257e9dfbac920058e5db9f916b2d',
        'd91aae8d': 'ed484d96764477f2d32221b944a21d815809a46c5530b507c3809c3cf32a6921',
        'a7330b6f': 'e2342e631c5fd4bbf7244e51e189a5bbe3b785e72ebb3b899d6582b34df78ea8',
        '0ffdc971': '704f8f7bcaf4c3f88a2ad70c5e6a2e86d2b49fa3584585a37076f7b4cc526466',
        'bc8be5d9': 'f91d5d0e8765c77fb4c8e647738ce266a7bf88d654f5282210502144a95843d2',
        '6e772bdb': '188f320a32571537b3f3d2672058c092a192e9684e0bd1f35de09bfb6ed30782',
        '97b09ef5': '709a9eb532a0483b020445def160381131e8ace9759cf3d6c5a75f03b4da6940',
        '83de0832': 'eb27127d7a01678408ea109783e64da4b5be6a1dea9882303d3ab7a6cfae0cdc',
        'b142287c': '72391370f4740c6ad284f20938d2d0a73412c4f107925ce1152129284721ec0a',
        'ee75756b': '3e613b997ecee62bf6012dd60932463ce4f9302b6cf69137e071546555195e18',
    }, require_current=require_current)


def repeat_reports(folder):
    verify_group(ROOT, [folder / 'rust-8eb967d1.json.gz'],
                 'c4abe497aae3ecce87c753038f06b7c6234c2a94101495e57c0deafcf33f92c8',
                 'historical signed zero denial repeat')
    verify_group(ROOT, [folder / 'rust-0ffdc971-repeat.json.gz'],
                 '563366a59871ec9ec30732d6a93f47d153587ef9ebe2ab0ecd13244c55ac475b',
                 'previous repeat at 0ffdc971')
    verify_group(ROOT, [folder / 'rust-bc8be5d9-repeat.json.gz'],
                 '50b0bf0e0608e22681540d7fc66d19a9ea8cdfa0263328f58bbe783f35debede',
                 'previous repeat at bc8be5d9')
    verify_group(ROOT, [folder / 'rust-6e772bdb-repeat.json.gz'],
                 'b0dd91f98a4ca325238ff6940696d3ed0a3cfe8c9b472b33928f82724ded55de',
                 'previous repeat at 6e772bdb')
    verify_group(ROOT, [folder / 'rust-97b09ef5-repeat.json.gz'],
                 'faf13778849e8194783fdbf0f37a3ce8f2471fe2d5ec98a57fce974510e643dd',
                 'previous repeat at 97b09ef5')
    verify_group(ROOT, [folder / 'rust-83de0832-repeat.json.gz'],
                 'a02f5ee1ddd9a0f70a25ff5ff3f7c1685d4ea14a6ba9c1bec7c678c197a4cdba',
                 'previous repeat at 83de0832')
    verify_group(ROOT, [folder / 'rust-b142287c-repeat.json.gz'],
                 '109d2708219bf310f0cde79bddd8810c51e7f00c86212595718848ff88d5ea96',
                 'previous repeat at b142287c')
    path = folder / 'rust-ee75756b-repeat.json.gz'
    verify_group(ROOT, [path],
                 'f5d8be9bc1860ce8246d7b67414b56b495f183f13526327f203ff28333b3f489',
                 'current signed zero denial repeat')
    records = json.loads(gzip.decompress(path.read_bytes()))
    require(type(records) is dict and set(records) == {'stock', 'observer'},
            'current signed zero-denial roles differ')
    return records


def verify(folder=FOLDER, raw_root=None, *, require_current=True):
    verify_group(ROOT, [folder / name for name in ('inputs.json', 'original.json', 'stock.json', 'observer.json', 'comparison.json')],
                 '9f7d447b61420536b340e39c2a6053f734eb9219da3c36ae99923d041b9501d7',
                 'signed scoped zero-denial comparison')
    rust = rust_reports(folder, require_current=require_current)
    size = validate_pair(folder, rust, raw_root, require_current=require_current)
    if require_current:
        # Private raw files belong to the selected capture only.
        require(validate_pair(folder, repeat_reports(folder), None, require_current=True) == size,
                'signed zero-denial repeat profile count differs')
    return size


def validate_pair(folder, rust, raw_root, *, require_current):
    ids, records = set(), {}
    for role in ('original', 'stock', 'observer'):
        record = json.loads((folder / 'original.json').read_bytes()) if role == 'original' else rust[role]
        observed = validate(record, role, require_current=require_current)
        require(ids.isdisjoint(observed), 'signed zero-denial process reused across executables')
        ids.update(observed)
        records[role] = record
        if raw_root is not None:
            source = raw_root / ('signed-zero-denial-' + role)
            for row in record['results']:
                name = f"v{row['family']}-{int(row['validating'])}-{row['kind']}-{row['repeat']}"
                verify_raw_trial(row, source / name, role)
            if role == 'original':
                prefix = 'tools/reference/ResolverValidation/'
                expected = {path.removeprefix(prefix): checksum for path, checksum in record['source_sha256'].items()
                            if path.startswith(prefix)}
                expected['Program.cs'] = record['runner_overlay_sha256']
                expected['ResolverSignedEcsScopes.cs'] = record['observer_sha256']
                compiled = source / 'source'
                actual = {path.relative_to(compiled).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in compiled.rglob('*') if path.is_file() and
                          not any(part in ('bin', 'obj') for part in path.relative_to(compiled).parts)}
                require(actual == expected, 'signed zero-denial compiled original source differs')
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
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw-root', type=Path)
    args = parser.parse_args()
    print(verify(raw_root=args.raw_root), 'signed scoped zero-denial processes verified; independent review remains open.')
