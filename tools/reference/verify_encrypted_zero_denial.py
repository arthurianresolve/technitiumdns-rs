"""Verify signed denial behavior, route selection and encrypted peer observations."""

from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import re

from committed_sources import source_digests
from compare_resolver_validation import same_record
from paired_rust_reports import candidates
import encrypted_zero_denial_case as default_case
from encrypted_zero_denial_case import ROOT, load_spec, route_index
from observe_s05_cache import validate_snapshots
from replay_resolver_service import require
from reviewed_evidence import verify_group
from runtime_qualification import qualify_runtime_source as validate_runtime_source
from signed_zero_denial_case import load_spec as base_spec
import verify_signed_zero_denial as base
from verify_zero_coexistence import validate_build


FOLDER = ROOT / 'evidence/s05/encrypted-zero-denial'


def connections(connections, exchanges, queries, transport, expected_source='127.0.0.1'):
    require(len(exchanges) == len(queries) and
            [row['connection'] for row in connections] == list(range(len(connections))),
            'encrypted zero-denial connection or exchange identity differs')
    counts = Counter()
    protocol = 'dot' if transport == 'dot' else 'h2'
    for exchange, query in zip(exchanges, queries, strict=True):
        require(type(exchange['connection']) is int and 0 <= exchange['connection'] < len(connections) and
                exchange['transport'] == protocol and
                all(exchange[key] == query[key] for key in ('query_sha256', 'reply_sha256')),
                'encrypted zero-denial request is not bound to its TLS connection')
        counts[exchange['connection']] += 1
    for connection in connections:
        require(type(connection['connection']) is type(connection['requests']) is int and
                connection['requests'] == counts[connection['connection']] and connection['tls'] == 'TLSv1.3' and
                connection['source'] == expected_source and
                connection['alpn'] in ((None, 'dot') if protocol == 'dot' else ('h2',)),
                'encrypted zero-denial TLS version, ALPN or request attribution differs')


def validate_fallback(row, role, position, spec):
    expected = role != 'original' and position != 'default'
    if not expected:
        require(row['route_controls'] == [] and not any(row[key] for key in
                ('fallback_queries', 'fallback_connections', 'fallback_exchanges', 'fallback_snapshots')),
                'encrypted zero-denial unexpected fallback traffic or state')
        return
    names = [spec['fallback']['name']] + ([spec['fallback']['rule_name']] if position == 'native' else [])
    require(len(row['route_controls']) == len(row['fallback_queries']) == len(names),
            'encrypted zero-denial fallback or competing-rule readiness control missing')
    for control, query, name in zip(row['route_controls'], row['fallback_queries'], names, strict=True):
        require(type(control) is dict and same_record(
                {key: value for key, value in control.items() if key not in ('query_sha256', 'reply_sha256')},
                dict(name=name, rcode=0, ad=False, do=True, address=spec['fallback']['address'], ttl=0, peer_queries=1)) and
                base.digest(control['query_sha256']) and base.digest(control['reply_sha256']) and
                query['name'] == name and query['type'] == 'A' and query['source'] == spec.get('peer_source', '127.0.0.1') and
                base.digest(query['query_sha256']) and base.digest(query['reply_sha256']),
                'encrypted zero-denial fallback received a workload request or lost its control')
    connections(row['fallback_connections'], row['fallback_exchanges'], row['fallback_queries'], row['transport'],
                spec.get('peer_source', '127.0.0.1'))
    snapshots = row['fallback_snapshots']
    if role == 'stock':
        require(snapshots == [], 'stock emitted fallback cache observations')
        return
    validate_snapshots(snapshots)
    require(len(snapshots) == len(names), 'encrypted zero-denial fallback cache control missing')
    for index, (snapshot, name) in enumerate(zip(snapshots, names, strict=True)):
        require(snapshot['name'] == name and snapshot['pid'] == row['process'] and
                snapshot['event'] == 'publish' and snapshot['entries'] == [] and
                type(snapshot['route']) is int and snapshot['route'] == index and
                all(type(snapshot[key]) is int and snapshot[key] == 0 for key in
                    ('generation', 'entry_count', 'scope_count', 'failure_count', 'flight_count', 'bytes')) and
                snapshot['request_in_flight'] is False, 'encrypted zero-denial fallback retained data or pending work')


def validate_cache(row, spec, position):
    index = route_index(position)
    # Verify the configured route before applying the common per-route invariants.
    adapted = copy.deepcopy(row)
    for snapshot in adapted['snapshots']:
        require(type(snapshot['route']) is int and snapshot['route'] == index and
                all(type(entry['route']) is int and entry['route'] == index and
                    type(entry['generation']) is int and entry['generation'] == 0 for entry in snapshot['entries']),
                'encrypted zero-denial selected or retained the wrong route')
        snapshot['route'] = 0
        for entry in snapshot['entries']:
            entry['route'] = 0
    base.validate_cache(adapted, spec)


def validate(record, role, position, case=default_case, *, require_current=True):
    spec, commit = case.load_spec(), record['source_commit']
    require(record['schema'] == 1 and record['case'] == spec['case'] and record['schedule'] == spec['schedule'] and
            record['role'] == role and record['position'] == position,
            'encrypted zero-denial case, role or route position differs')
    require(record['source_sha256'] == source_digests(ROOT, commit, case.source_paths(commit)) and
            record['source_sha256'][case.INPUT] == hashlib.sha256((ROOT / case.INPUT).read_bytes()).hexdigest() and
            record['source_sha256'][spec['parent_workload']] == spec['parent_sha256'],
            'encrypted zero-denial source or independent workload differs')
    tools = record['tools']
    require({key: tools[key] for key in ('dnspython', 'cryptography', 'h2')} ==
            dict(dnspython='2.9.2', cryptography='51.0.1', h2='4.3.0') and
            re.fullmatch(r'3\.13\.\d+', tools['python']) and tools['openssl'].startswith('OpenSSL ') and
            tools['openssl_cli'].startswith('OpenSSL '), 'encrypted zero-denial development tools differ')
    if role == 'original':
        require(record['sdk'] == '10.0.405' and base.digest(record['runner_sha256']) and
                record['runner_overlay_sha256'] == hashlib.sha256(case.runner_source(base.historical(
                    commit, 'tools/reference/ResolverValidation/Program.cs').decode(), position).encode()).hexdigest() and
                record['observer_sha256'] == hashlib.sha256(base.historical(
                    commit, 'tools/reference/signed_zero_denial_original.cs')).hexdigest(),
                'encrypted zero-denial original runner or cache observer differs')
        baseline = json.loads((ROOT / 'evidence/s05/resolver-validation-ecs-reference.json').read_bytes())
        assemblies = {entry['identity'].split(', ', 1)[0]: entry['sha256']
                      for entry in baseline['provenance']['assemblies']}
    else:
        validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
        validate_build(record, role, require_current=require_current)
        assemblies = None
    rows = record['results']
    require([(r['transport'], r['family'], r['validating'], r['kind'], r['repeat']) for r in rows] == list(case.profiles(spec)),
            'encrypted zero-denial transport, profile or repeat missing')
    ids = {row['process'] for row in rows}
    require(len(ids) == len(rows) == 32 and all(type(pid) is int and pid > 0 for pid in ids),
            'encrypted zero-denial process reused')
    for row in rows:
        require(row['fixture_chain_verified'] is True and row['loaded_assemblies'] == assemblies and
                row['authority'] == dict(rcode=0, aa=True, address=spec['authority']['address'], peer_queries=0) and
                re.fullmatch(r'net:\[\d+\]', row['namespace']) and re.fullmatch(r'net:\[\d+\]', row['outer_namespace']) and
                row['namespace'] != row['outer_namespace'] and row['interfaces'] == ['lo'] and
                all(base.digest(row[key]) for key in ('anchor_sha256', 'certificate_sha256', 'raw_capture_sha256')),
                'encrypted zero-denial fixture, authority, isolation or identity differs')
        require((type(row['runtime']) is str and re.fullmatch(r'10\.0\.\d+', row['runtime']) and
                 row['framework'] == '.NET ' + row['runtime']) if role == 'original' else
                row['runtime'] is row['framework'] is None, 'encrypted zero-denial runtime identity differs')
        base.validate_replies(row, spec, role)
        connections(row['connections'], row['encrypted_exchanges'], row['queries'], row['transport'],
                    spec.get('peer_source', '127.0.0.1'))
        validate_fallback(row, role, position, spec)
        if role == 'original':
            require(row['snapshots'] == [], 'original substituted native cache observations')
            base.validate_original_cache(row, spec)
        else:
            require(row['retained'] == [], 'Rust substituted original cache observations')
            if role == 'stock':
                require(row['snapshots'] == [], 'stock emitted encrypted cache observations')
            else:
                validate_cache(row, spec, position)
    return ids


def comparison(records, case=default_case):
    details = []
    totals = Counter()
    for position in case.load_spec()['positions']:
        for transport in case.load_spec()['transports']:
            original, stock = [dict(results=[row for row in records[role, position]['results']
                                            if row['transport'] == transport]) for role in ('original', 'stock')]
            measured = base.comparison(original, stock)
            detail = dict(position=position, transport=transport,
                          **{key: measured[key] for key in ('profiles', 'compared_resolver_replies', 'differences',
                             'maximum_positive_ttl_delta', 'original_peer_queries', 'rust_peer_queries')},
                          original_tls_connections=sum(len(row['connections']) for row in original['results']),
                          rust_tls_connections=sum(len(row['connections']) for row in stock['results']))
            details.append(detail)
            totals.update(detail['differences'])
    return dict(schema=1, case=case.load_spec()['case'], schedule=case.load_spec()['schedule'], profiles=96,
                compared_resolver_replies=576, matched_authority_controls=96,
                differences=dict(sorted(totals.items())), details=details,
                original_peer_queries=sum(row['original_peer_queries'] for row in details),
                rust_peer_queries=sum(row['rust_peer_queries'] for row in details),
                approval='pending independent review')


def verify_raw_trial(row, folder, role, expected_source='127.0.0.1'):
    # The fallback control precedes the six workload observations in the raw sidecar.
    raw_view = dict(row, snapshots=[*row['fallback_snapshots'], *row['snapshots']])
    base.verify_raw_trial(raw_view, folder, role)
    events = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
    for prefix, reported, exchanges in (('', row['connections'], row['encrypted_exchanges']),
                                        ('fallback-', row['fallback_connections'], row['fallback_exchanges'])):
        require([event['value'] for event in events if event['event'] == prefix + 'connection'] ==
                [{**connection, 'requests': 0} for connection in reported] and
                [event['value'] for event in events if event['event'] == prefix + 'encrypted-exchange'] == exchanges,
                'encrypted zero-denial retained TLS connection bindings differ')
        incoming = [event for event in events if event['event'] == prefix + 'encrypted-query']
        require(len(incoming) == len(exchanges) and all(event['connection'] == exchange['connection'] and
                event['source'] == expected_source and hashlib.sha256(bytes.fromhex(event['query_hex'])).hexdigest() ==
                exchange['query_sha256'] for event, exchange in zip(incoming, exchanges, strict=True)),
                'encrypted zero-denial raw incoming request attribution differs')
    if role == 'original':
        identity, = [event['value'] for event in events if event['event'] == 'identity']
        require(identity['runtime'] == row['runtime'] and identity['framework'] == row['framework'],
                'encrypted zero-denial actual original runtime differs from raw identity')
    controls = [event for event in events if event['event'] == 'fallback-client']
    require(len(controls) == len(row['route_controls']), 'encrypted zero-denial raw route control missing')
    for event, control in zip(controls, row['route_controls'], strict=True):
        require(event['name'] == control['name'] and all(
                hashlib.sha256(bytes.fromhex(event[key + '_hex'])).hexdigest() == control[digest_key]
                for key, digest_key in (('query', 'query_sha256'), ('response', 'reply_sha256'))),
                'encrypted zero-denial raw fallback control differs')


def rust_reports(folder, *, require_current):
    return candidates(folder, {
        '608c18b5': '205f74e900e312c4cea913d348e38ab1aa4ef3fc9c7651e1bcf78804ce84b624',
        'd91aae8d': 'b1e0a0c81ed575ad9a795dcfd688e3bd6d61a6dc445f695861128911640bcdea',
        'a7330b6f': 'f98f277e839cdc1cdea3c9186528ca5b855a621cec2827cb5229ea3c98e04188',
        '0ffdc971': 'a114f262adba919d81e01850405f19364e1806c841f1c5d927db9484a36f6f4b',
        'b142287c': '7b78586ccd750dbe761887915d2076e53fb71c7157de49b6973db4df4848c32a',
    'ee75756b': 'c61eaf4422f76f91fdc2ef492351943b0c85152e93802c85e1efe7ffa3a1a091',
    }, require_current=require_current, positions=load_spec()['positions'])


def verify(folder=FOLDER, raw_root=None, *, require_current=True):
    paths = [folder / 'inputs.json'] + [folder / f'{role}-{position}.json'
             for role in ('original', 'stock', 'observer') for position in load_spec()['positions']] + [folder / 'comparison.json']
    verify_group(ROOT, paths, '9a78147dec4d44d0c2d68b7663c372e41646f4aa3ad2c877187476df14ed74e0', 'encrypted signed-denial comparison')
    rust = rust_reports(folder, require_current=require_current)
    records, ids = {}, set()
    for role in ('original', 'stock', 'observer'):
        for position in load_spec()['positions']:
            record = (json.loads((folder / f'original-{position}.json').read_bytes())
                      if role == 'original' else rust[f'{role}-{position}'])
            observed = validate(record, role, position, require_current=require_current)
            require(ids.isdisjoint(observed), 'encrypted zero-denial process reused across profiles or binaries')
            ids.update(observed)
            records[role, position] = record
            if raw_root is not None:
                source = raw_root / f'encrypted-zero-denial-{role}-{position}'
                for row in record['results']:
                    name = f"{row['transport']}-v{row['family']}-{int(row['validating'])}-{row['kind']}-{row['repeat']}"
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
                    require(actual == expected, 'encrypted zero-denial compiled original source differs')
    for position in load_spec()['positions']:
        stock, observer = records['stock', position], records['observer', position]
        require(stock['daemon_sha256'] != observer['daemon_sha256'], 'encrypted observer substituted for stock')
        for left, right in zip(stock['results'], observer['results'], strict=True):
            for index, (a, b) in enumerate(zip(left['replies'], right['replies'], strict=True)):
                plain = [{key: value for key, value in row.items() if key != 'wire_sha256'} for row in (a, b)]
                if index == 5:
                    ttl = plain[1]['answers'][0]['ttl']
                    require(abs(plain[0]['answers'][0]['ttl'] - ttl) <= 2, 'encrypted observer TTL differs')
                    plain[0]['answers'] = [{**entry, 'ttl': ttl} for entry in plain[0]['answers']]
                require(plain[0] == plain[1], 'encrypted observer changed client results or peer work')
    require(json.loads((folder / 'comparison.json').read_bytes()) == comparison(records),
            'encrypted zero-denial comparison summary differs')
    return len(ids)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw-root', type=Path)
    args = parser.parse_args()
    print(verify(raw_root=args.raw_root), 'encrypted signed-denial processes verified; independent review remains open.')
