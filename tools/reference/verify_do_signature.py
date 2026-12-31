"""Verify source-bound DO, signature and signed-negative integration observations."""

import copy
import hashlib
import json
import re
import subprocess

from capture_original_do import SOURCES as ORIGINAL_SOURCES, MODES, fixture
from compare_resolver_iterative import expected_peer
from compare_resolver_validation import same_record
from replay_do_signature import SOURCES as NATIVE_SOURCES
from replay_negative_integrated import SOURCES as NEGATIVE_SOURCES
from replay_resolver_service import ROOT, require
from reviewed_evidence import verify_group
from runtime_qualification import qualify_runtime_source as validate_runtime_source


FOLDER = ROOT / 'evidence/s05/do-signature'
POLICY_DIGESTS = {
    '68700e9': ('68700e9', '063bc452a63627ecfed9e838249ca293cf2a7305101061fce17a0a46ea84e8c6'),
    # These two report producers carried the 68700e9 binaries and policy cohort.
    'ff6cf6c': ('68700e9', '063bc452a63627ecfed9e838249ca293cf2a7305101061fce17a0a46ea84e8c6'),
    'f626952': ('68700e9', '063bc452a63627ecfed9e838249ca293cf2a7305101061fce17a0a46ea84e8c6'),
    'ee75756': ('ee75756', '71e42cfef8b77cf15ddd4791d24d20b369d03616970f30a51bf9c8434041dbf5'),
    '846eb95': ('846eb95', 'f718c4ed9e7adb9bd156fc74a3056e15422ea7f54d993e9840c56359eba99aa4'),
}


def historical(commit, path):
    return subprocess.check_output(['git', 'show', commit + ':' + path], cwd=ROOT)


def sources(record, paths):
    require(set(record['source_sha256']) == set(paths) and
            all(digest == hashlib.sha256(historical(record['source_commit'], path)).hexdigest()
                for path, digest in record['source_sha256'].items()), 'DO capture source differs')


def processes(rows, key):
    ids = [row[key] for row in rows]
    require(len(ids) == len(set(ids)) and all(type(pid) is int and pid > 0 for pid in ids),
            'DO capture process reused or missing')
    return set(ids)


def validate_original(record):
    require(record['schema'] == 1 and record['case_ids'] ==
            ['S05-FORWARD-002', 'S05-ITERATIVE-ORIGINAL-001'] and record['modes'] == list(MODES),
            'original DO case or route differs')
    paths = list(ORIGINAL_SOURCES) + subprocess.check_output(
        ['git', 'ls-tree', '-r', '--name-only', record['source_commit'], '--',
         'tools/reference/ResolverValidation'], cwd=ROOT, text=True).splitlines()
    sources(record, paths)
    require(record['sdk'] == '10.0.405' and re.fullmatch('[a-f0-9]{64}', record['runner_sha256']),
            'original DO runner identity missing')
    baseline = json.loads((ROOT / 'evidence/s05/pq-dnssec-policy-68700e9.json').read_bytes())['runs'][0]
    require(record['peer_sha256'] == baseline['peer_binary_sha256'], 'original DO peer differs')
    rows = record['results']
    expected_order = [(mode, repeat, index) for mode in MODES for repeat in ('a', 'b')
                      for index in range(len(fixture(mode)[0]['trials']))]
    require([(r['mode'], r['repeat'], r['index']) for r in rows] == expected_order,
            'original DO route, scenario or repeat missing')
    ids = processes(rows, 'process')
    require(ids.isdisjoint(processes(rows, 'peer_process')), 'original server substituted for peer')
    for row in rows:
        mode = row['mode']
        spec, reference = fixture(mode)
        expected = reference['trials'][row['index']]
        require((row['scenario'], row['validating']) == (expected['scenario'], expected['validation'])
                and row['loaded_assemblies'] == {r['identity'].split(', ', 1)[0]: r['sha256']
                                               for r in reference['provenance']['assemblies']} and
                row['client_query_dnssec_ok'] is True, 'original DO trial or assemblies differ')
        require(set(row['raw_sha256']) == {'reference.jsonl', 'trace'} and
                all(re.fullmatch('[a-f0-9]{64}', value) for value in
                    [row['anchor_sha256'], *row['raw_sha256'].values()]), 'original DO raw binding missing')
        replies = copy.deepcopy(expected['replies'])
        for reply in replies:
            reply['dnssec_ok'] = expected['validation'] if mode == 'iterative' else True
        require(same_record(row['replies'], replies), 'original DO response or warm peer work differs')
        if mode == 'iterative':
            require(same_record(row['peer'], expected_peer(expected, spec)) and
                    row['encrypted_connections'] is row['encrypted_peer_names_observed'] is None,
                    'original iterative peer path differs')
        else:
            require(row['encrypted_connections'] == 1 and row['encrypted_peer_names_observed'] is False,
                    'original encrypted connection or observation scope differs')
            require([r['type'] for r in row['peer']] == [r['type'] for r in expected['peer']] and
                    all(r['transport'] == ('dot' if mode == 'tls' else 'doh2') and
                        r['source'] == '127.0.0.1' and r['listener'] == '127.0.0.12:8854' and
                        r['sni'] == 'peer.lab.example.com' and
                        (r['alpn'] in (None, 'dot') if mode == 'tls' else r['alpn'] == 'h2') and
                        r['do'] is r['cd'] is expected['validation'] and
                        r['ecs_request'] is r['ecs_response'] is None for r in row['peer']),
                    'original encrypted peer fields differ')
    return ids


def validate_native(record, *, require_current=True):
    """Check signed replies and peer work for clients requesting DNSSEC data.

    With validation off, Technitium omits the signature. Rust returns the
    supplied RRSIG to a DO=1 client, even when the signature was altered.
    AD stays clear because the resolver has not authenticated the answer.
    """
    require(record['schema'] == 1 and record['case_ids'] ==
            ['S05-ITERATIVE-ORIGINAL-001', 'S05-FORWARD-002'], 'native DO case differs')
    sources(record, NATIVE_SOURCES)
    validate_build(record, require_current=require_current)
    rows = record['results']
    require([(r['mode'], r['scenario'], r['validating']) for r in rows] ==
            [(mode, row['scenario'], row['validation']) for mode in MODES
             for row in fixture(mode)[1]['trials']], 'native DO scenario missing')
    ids = processes(rows, 'process')
    require(len(ids) == record['local_authority_controls'] == record['plain_client_controls'] == 18,
            'native DO authority or plain-client control missing')
    for row in rows:
        mode, validating = row['mode'], row['validating']
        _, reference = fixture(mode)
        original = next(r for r in reference['trials'] if
                        (r['scenario'], r['validation']) == (row['scenario'], validating))
        count = (11 if validating else 4) if mode == 'iterative' else (8 if validating else 1)
        expected_replies = []
        for index in (0, 1, 2, 1):
            reply = copy.deepcopy(original['replies'][index])
            reply.update(peer_queries=count, dnssec_ok=True)
            if not validating and row['scenario'] != 'insecure_delegation':
                reply.update(answers=[1, 46], signatures=[dict(type_covered=1, algorithm=15)])
            expected_replies.append(reply)
        require(same_record(row['replies'], expected_replies), 'native DO reply or peer work differs')
        types = ([1, 2, 43, 48, 43, 48, 43, 48] if row['scenario'] == 'insecure_delegation'
                 else [1, 48, 43, 48, 43, 48, 43, 48]) if validating else [1]
        if mode == 'iterative':
            types = [2, 2, 2, *types]
        require([r['type'] for r in row['peer']] == types and
                all(r['source'] == '127.0.0.22' and r['do'] is True for r in row['peer']),
                'native DO peer query sequence or source differs')
        if mode == 'iterative':
            require(row['encrypted_connections'] is None and
                    all(r['rd'] is r['cd'] is r['ecs'] is False for r in row['peer']) and
                    {r['listener'] for r in row['peer']} == {f'127.0.0.{i}:53' for i in range(12, 16)},
                    'native iterative route differs')
        else:
            require(row['encrypted_connections'] == 1 and
                    all(r['transport'] == ('dot' if mode == 'tls' else 'doh2') and
                        r['sni'] == 'peer.lab.example.com' and
                        r['alpn'] == (None if mode == 'tls' else 'h2') and
                        r['listener'] == '127.0.0.12:8854' and r['cd'] is validating and
                        r['ecs_request'] is r['ecs_response'] is None for r in row['peer']),
                    'native encrypted route differs')
    return ids


def validate_build(record, *, require_current=True):
    validate_runtime_source(record['runtime_source'], ROOT, record['source_commit'], require_current=require_current)
    revision = record['source_commit'][:7]
    require(revision in POLICY_DIGESTS, 'signed replay build source has no pinned policy reference')
    policy_revision, policy_digest = POLICY_DIGESTS[revision]
    path = ROOT / f'evidence/s05/pq-dnssec-policy-{policy_revision}.json'
    require(hashlib.sha256(path.read_bytes()).hexdigest() == policy_digest,
            'signed replay build reference changed')
    if require_current:
        require(revision == '846eb95', 'signed replay build source is not the current signed replay')
        require(all(hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == digest
                    for path, digest in record['source_sha256'].items()), 'signed replay inputs changed')
    baseline = json.loads(path.read_bytes())['runs'][0]
    require(record['daemon_sha256'] == baseline['daemon_binary_sha256'] and
            record['peer_sha256'] == baseline['peer_binary_sha256'] and
            record['feature'] == 'tdns-resolver/fixture-roots', 'signed replay build identity differs')


def validate_negative(record, *, require_current=True):
    require(record['schema'] == 1 and record['case'] == 'S05-VALIDATION-002', 'negative case differs')
    sources(record, NEGATIVE_SOURCES)
    validate_build(record, require_current=require_current)
    ids = processes([dict(pid=pid) for pid in record['processes']], 'pid')
    require(len(ids) == record['local_authority_controls'] == 6 and
            record['trials']['case'] == record['case'], 'negative authority control missing')
    for family, fixture_name in [('ordinary', 'negative-proof'), ('semantic', 'negative-semantic')]:
        reference = json.loads((ROOT / ('evidence/s05/resolver-' + fixture_name + '-reference.json')).read_bytes())
        rows = record['trials'][family]
        require([(r['scenario'], r['name']) for r in rows] ==
                [(r['scenario'], r['name']) for r in reference['trials']], 'negative scenario missing')
        for row, original in zip(rows, reference['trials'], strict=True):
            require(len(row['replies']) == 4, 'negative phase missing')
            for index, reply in enumerate(row['replies']):
                expected = copy.deepcopy(original['replies'][index])
                expected.pop('peer_queries')
                if family == 'semantic':
                    cd = index == 2
                    if not cd:
                        expected.update(rcode=2, ad=False, answers=[], authority=[], signatures=[], nsec=[])
                    expected['ede'] = [dict(code=6 if cd else 12, text='Attack detected! lab.example.com NSEC IN')]
                require(same_record(reply, expected), 'negative client response differs')
            counts = dict(nodata=8, bad_denial=10, nxdomain=8, bad_nxdomain=11,
                          wrong_nodata_bitmap=8, wrong_nxdomain_interval=8)
            require(len(row['peer']) == counts[row['scenario']] and
                    all(r['source'] == '127.0.0.22' and r['do'] is r['cd'] is True for r in row['peer']),
                    'negative peer work differs')
    return ids


def verify(folder=FOLDER, *, require_current=True):
    require(type(require_current) is bool, 'signed replay qualification mode must be boolean')

    def paths(suffix):
        return [folder / f'{family}{suffix}-{repeat}.json'
                for family in ('native', 'negative') for repeat in ('a', 'b')]

    verify_group(ROOT, [folder / 'original.json', *paths('')],
                 'd8253feca6edce80cfb7771f887442dad96482a085392bf90715a574029b0126',
                 'historical signed-route comparison')
    verify_group(ROOT, paths('-608c18b5'), '4b4e3429249af5c99edc585b945b8b0a154a717b94d6532cfc6fed3e03c42f6f',
                 'signed-route comparison before the DNSSEC lifetime correction')
    verify_group(ROOT, paths('-d91aae8d'), 'e20f17081991407462fb8c6e384f43f3fe46738939a461e9f31fca8c209a9b97',
                 'signed-route comparison before the signature-expiry correction')
    verify_group(ROOT, paths('-a7330b6f'), 'af9b321b37f2047e94d99019c1c1720afafaa6f6ba42b523d5addacf9ce6cb2e',
                 'signed-route comparison at a7330b6f')
    verify_group(ROOT, paths('-0ffdc971'), '6cbda92b215a640ccadc2a1278ccc3c542a00388769b5e96b5dc60e170963bc2',
                 'signed-route comparison at 0ffdc971')
    verify_group(ROOT, paths('-c1ee97d7'), '68947f5bec9154c42ad81271179a483dec266684b0da01d9bb08de7be09c672c',
                 'signed-route comparison at c1ee97d7')
    require(hashlib.sha256((ROOT / 'evidence/s05/pq-dnssec-policy-c1ee97d.json').read_bytes()).hexdigest() ==
            '9d7e7a011877cd6799f6e215e01e46dd3024c2e50e9727ffbf40ee6b972edcba',
            'signed replay build reference at c1ee97d7 changed')
    verify_group(ROOT, paths('-bc8be5d9'), '62da9a032c0638684c3968a5230f003e2b3c070d74c6fa37c235023f3bc1f47a',
                 'signed-route comparison at bc8be5d9')
    require(hashlib.sha256((ROOT / 'evidence/s05/pq-dnssec-policy-bc8be5d.json').read_bytes()).hexdigest() ==
            '5999c927a032f3a84e40ee44b0828c841bc35172de1d530adb5ca99ad9403def',
            'signed replay build reference at bc8be5d9 changed')
    verify_group(ROOT, paths('-6e772bdb'), '990e1368abc4ff2d22c7cdd3ade4d6f4177d471e37fcce5f64ad5cd97690448a',
                 'signed-route comparison at 6e772bdb')
    require(hashlib.sha256((ROOT / 'evidence/s05/pq-dnssec-policy-6e772bd.json').read_bytes()).hexdigest() ==
            '4e5382ed692bf30043c4a45c21c1853df2662229c664c9fa2ef0662f9cbaa342',
            'signed replay build reference at 6e772bdb changed')
    verify_group(ROOT, paths('-97b09ef5'), 'd7bec9dee519b1d360a0d8f3193b3179646bddf83e4139221a0917777000ca55',
                 'signed-route comparison at 97b09ef5')
    require(hashlib.sha256((ROOT / 'evidence/s05/pq-dnssec-policy-97b09ef.json').read_bytes()).hexdigest() ==
            'c3fd1ab4b6d31f307a7994e1baf27129b553dd4cb334a4617bd5de24ef1c6542',
            'signed replay build reference at 97b09ef5 changed')
    verify_group(ROOT, paths('-83de0832'), '75c596b06063be1cf3e5d3eb0bc94ed5f52ff959c275c310ec08407897040ae9',
                 'signed-route comparison at 83de0832')
    require(hashlib.sha256((ROOT / 'evidence/s05/pq-dnssec-policy-83de083.json').read_bytes()).hexdigest() ==
            '1b28fd9ef0dbec08eb8f9197868477d1c21f6bd6ded6aa59d6e07b141c5061ed',
            'signed replay build reference at 83de0832 changed')
    verify_group(ROOT, paths('-b142287c'), '91c1570c7b5f64815d7de907ebe9365a77ca5c43b6fdbef7feea21d7d4c86711',
                 'signed-route comparison at b142287c')
    require(hashlib.sha256((ROOT / 'evidence/s05/pq-dnssec-policy-b142287.json').read_bytes()).hexdigest() ==
            '77032bca0de3e4c525c6141f50820ee7c384afe0ab36188d231c9b33b1f22bdb',
            'signed replay build reference at b142287c changed')
    verify_group(ROOT, paths('-ee75756b'), '31a6d819d8d35ac91c1bdc54ae1c6dc9931d4ab64dc54ae8a9ac0d285ac89fe8',
                 'archived signed-route comparison at ee75756b')
    archived_summaries = {}
    archived_ids = set()
    for family, validator in [('native', validate_native), ('negative', validate_negative)]:
        previous = None
        for repeat in ('a', 'b'):
            record = json.loads((folder / f'{family}-ee75756b-{repeat}.json').read_bytes())
            observed = validator(record, require_current=False)
            require(archived_ids.isdisjoint(observed), 'archived signed replay process reused across captures')
            archived_ids.update(observed)
            summary = copy.deepcopy(record.get('trials', record.get('results')))
            if family == 'native':
                for row in summary:
                    row.pop('process')
            require(previous is None or same_record(previous, summary),
                    'archived signed paired outcomes differ')
            previous = summary
        archived_summaries[family] = previous
    suffix = '-846eb95d' if require_current else ''
    if require_current:
        verify_group(ROOT, paths(suffix), 'c5bd6ffaf646435b03d8faa2882fcc6be50437aad915ff8c809f78bffe36d674',
                     'current signed-route comparison')
    original = json.loads((folder / 'original.json').read_bytes())
    ids = validate_original(original)
    for family, validator in [('native', validate_native), ('negative', validate_negative)]:
        previous = None
        for repeat in ('a', 'b'):
            record = json.loads((folder / f'{family}{suffix}-{repeat}.json').read_bytes())
            observed = validator(record, require_current=require_current)
            require(ids.isdisjoint(observed), 'signed replay process reused across captures')
            ids.update(observed)
            summary = copy.deepcopy(record.get('trials', record.get('results')))
            if family == 'native':
                for row in summary:
                    row.pop('process')
            require(previous is None or same_record(previous, summary), 'signed paired outcomes differ')
            previous = summary
        require(same_record(archived_summaries[family], previous),
                f'archived ee75756b signed {family} outcomes differ from the current replay')
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'original and Rust signed-route processes verified; review remains open.')
