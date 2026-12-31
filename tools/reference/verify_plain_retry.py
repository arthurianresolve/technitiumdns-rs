"""Check sequential DO=0/1 plain retries, peer work and direct cache state."""

import copy
import hashlib
import json
import re
import subprocess

from committed_sources import source_digests
from reviewed_evidence import verify_group
from verify_s05_gap_evidence import default_cache_binary
from capture_plain_retry import ROOT, SOURCES, runner_source
from compare_resolver_validation import same_record
from observe_s05_cache import POOL, PROBE, overlay, validate_snapshots
from replay_resolver_service import require
from runtime_qualification import qualify_runtime_source as validate_runtime_source


FOLDER = ROOT / 'evidence/s05/plain-retry-cache'
CURRENT_SUFFIX = '-dd38c730'


def historical(commit, path):
    return subprocess.check_output(['git', 'show', commit + ':' + str(path)], cwd=ROOT)


def identity(record):
    require(record['schema'] == 1 and record['case'] == 'S05-FAILURE-001', 'plain-retry case differs')
    commit = record['source_commit']
    paths = list(SOURCES) + subprocess.check_output(
        ['git', 'ls-tree', '-r', '--name-only', commit, '--', 'tools/reference/ResolverReply'],
        cwd=ROOT, text=True).splitlines()
    require(record['source_sha256'] == source_digests(ROOT, commit, paths), 'plain-retry capture source differs')
    rows = record['results']
    require([(r['client_dnssec_ok'], r['repeat']) for r in rows] ==
            [(enabled, repeat) for enabled in (False, True) for repeat in ('a', 'b')],
            'plain-retry DO profile or repeat missing')
    ids = {row['process'] for row in rows}
    require(len(ids) == len(rows) == 4 and all(type(pid) is int and pid > 0 for pid in ids),
            'plain-retry process reused')
    return ids


def client(reply, index, enabled):
    require(59 <= reply['ttl'] <= 60 and type(reply['ttl']) is int, 'plain-retry reply TTL differs')
    expected = dict(id=54300 + index, rcode=0, ad=False, address='192.0.2.29',
                    ttl=reply['ttl'], dnssec_ok=enabled, signatures=[], ede=[])
    require(same_record(reply, expected), 'plain-retry client DO, signature or answer differs')


def validate_original(record):
    ids = identity(record)
    expected_overlay = runner_source(historical(record['source_commit'],
                                                'tools/reference/ResolverReply/ResolverTimeout.cs').decode())
    require(record['runner_overlay_sha256'] == hashlib.sha256(expected_overlay.encode()).hexdigest()
            and re.fullmatch('[a-f0-9]{64}', record['runner_sha256']) and record['sdk'] == '10.0.405',
            'original plain-retry runner overlay or build differs')
    baseline = json.loads((ROOT / 'evidence/s05/resolver-timeout-fallback-reference.json').read_bytes())
    assemblies = {row['identity'].split(', ', 1)[0]: row['sha256']
                  for row in baseline['provenance']['assemblies']}
    for row in record['results']:
        require(row['loaded_assemblies'] == assemblies and re.fullmatch('[a-f0-9]{64}', row['raw_sha256']),
                'original plain-retry assemblies or raw binding differs')
        require(row['cold_peer_queries'] == 2 and row['warm_peer_queries'] == 0 and
                row['peer'] == [dict(edns=True, dnssec_ok=False), dict(edns=False, dnssec_ok=False)]
                and row['published'] == baseline['trial']['published'], 'original plain-retry cache or peer work differs')
        require(len(row['replies']) == 2, 'original plain-retry warm read missing')
        for index, reply in enumerate(row['replies']):
            client(reply, index, False)
    return ids


def validate_native(record, variant, *, require_current=True):
    """Check which clients can reuse an answer from a retry without EDNS.

    The first request sets DO upstream for either client. A plain retry
    cannot request signatures, so only a DO=0 client can reuse its answer.
    A fresh cache entry can therefore still require a fetch for DO=1.
    """
    ids = identity(record)
    validate_runtime_source(record['runtime_source'], ROOT, record['source_commit'], require_current=require_current)
    if require_current:
        require(all(hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == record['source_sha256'][path]
                    for path in SOURCES), 'plain-retry current capture inputs changed')
    binary = default_cache_binary(variant, current=require_current)
    require(record['variant'] == variant and record['daemon_sha256'] == binary,
            'plain-retry stock/observer build differs')
    if variant == 'observer':
        require(record['overlay_sha256'] == hashlib.sha256(overlay(
            historical(record['source_commit'], POOL).decode(),
            historical(record['source_commit'], PROBE).decode()).encode()).hexdigest(),
            'plain-retry observation overlay differs')
    for row in record['results']:
        enabled = row['client_dnssec_ok']
        require([entry['phase'] for entry in row['rows']] == ['first', 'next'], 'plain-retry phase missing')
        for index, entry in enumerate(row['rows']):
            client(entry['client'], index, enabled)
            expected_peer = [dict(edns=True, do=True), dict(edns=False, do=False)] if index == 0 or enabled else []
            require(entry['peer'] == expected_peer and entry['within_client_budget'] is True and
                    entry['late_peer_request'] is False, 'plain-retry native peer work or deadline differs')
        snapshots = row['snapshots']
        if variant == 'stock':
            require(snapshots == [], 'stock emitted plain-retry observations')
            continue
        validate_snapshots(snapshots)
        require(len(snapshots) == 2 and [s['event'] for s in snapshots] ==
                ['publish', 'publish' if enabled else 'warm'], 'plain-retry cache event differs')
        for snapshot in snapshots:
            require(snapshot['pid'] == row['process'] and snapshot['name'] == 'fallback.lab.example.com.'
                    and snapshot['entry_count'] == 1 and snapshot['scope_count'] == 0 and
                    snapshot['failure_count'] == snapshot['flight_count'] == 0,
                    'plain-retry cache process, entries or flight accounting differs')
            entry, = snapshot['entries']
            require(entry['name'] == snapshot['name'] and entry['need_signatures'] is False and
                    entry['signatures_requested'] is False and entry['validating'] is False and
                    entry['network'] is entry['ecs'] is None and entry['ttl'] == 60 and
                    entry['fresh'] is entry['eligible'] is True,
                    'plain-retry cached proof capability differs')
            if snapshot['event'] == 'warm':
                require(snapshot['cached'] is entry['selected'] is True, 'plain-retry warm selection differs')
    return ids


def verify(folder=FOLDER, *, require_current=True):
    require(type(require_current) is bool, 'plain-retry qualification mode must be boolean')
    verify_group(ROOT, [folder / name for name in ('original.json', 'stock.json', 'observer.json')],
                 '58028a9a6f8555d723d8a91b6ea59d502825710d03cfa6b472a11d3027e44bf6',
                 'historical plain-retry comparison')
    verify_group(ROOT, [folder / f'{role}-608c18b5.json' for role in ('stock', 'observer')],
                 '20b6c99a30480159c5a2e84efab62507a7ab209f93bbeba5400ae760ca2925d8',
                 'plain retry before the DNSSEC lifetime correction')
    verify_group(ROOT, [folder / f'{role}-d91aae8d.json' for role in ('stock', 'observer')],
                 'e57a0c33ebe55c1fcbe01c8f7022be98ddf99e2319ab43fd373d57be736c6d02',
                 'plain retry before the signature-expiry correction')
    verify_group(ROOT, [folder / f'{role}-48af38e9.json' for role in ('stock', 'observer')],
                 '8956ad0664fe84d177b6f115c61a7f80163fbdffafbba6a59467f815e7b0c1d1',
                 'plain retry before separate signature and TTL miss counters')
    verify_group(ROOT, [folder / f'{role}-68857437.json' for role in ('stock', 'observer')],
                 'e497ae3c625617e96d4a3d5c9d80268c91726e416c4e2ee60bef33d7519668a1',
                 'plain retry at 68857437')
    verify_group(ROOT, [folder / f'{role}-0ffdc971.json' for role in ('stock', 'observer')],
                 'a7321d5891113cecc789f817f5436dae9625ebb3946a2042e82f3700e5d3499e',
                 'plain retry at 0ffdc971')
    verify_group(ROOT, [folder / f'{role}-c1ee97d7.json' for role in ('stock', 'observer')],
                 '11c87faae6a50e1fe2232d51af2aa1c88cc680438a52f62e525b7dda91ba0213',
                 'plain retry at c1ee97d7')
    verify_group(ROOT, [folder / f'{role}-bc8be5d9.json' for role in ('stock', 'observer')],
                 '07a36010f7c17a52130bc8c0a3817ba2e912421e57ddb2083a563c7877ae6fe8',
                 'plain retry at bc8be5d9')
    verify_group(ROOT, [folder / f'{role}-6e772bdb.json' for role in ('stock', 'observer')],
                 '38ff7278a06da12c04426507134d0512e7b9d87f8da2b0a5fe15b4adf648d9f8',
                 'plain retry at 6e772bdb')
    verify_group(ROOT, [folder / f'{role}-97b09ef5.json' for role in ('stock', 'observer')],
                 '57929f82c8ecd889dde97371d3a39c745ba9d637ea7cc72ae14d7b352fed5ec3',
                 'plain retry at 97b09ef5')
    verify_group(ROOT, [folder / f'{role}-83de0832.json' for role in ('stock', 'observer')],
                 '25a50b002afe341ad1cf8a6989c683ac5113e7ae0359f256bce8cc16c14a951a',
                 'plain retry at 83de0832')
    verify_group(ROOT, [folder / f'{role}-b142287c.json' for role in ('stock', 'observer')],
                 '3d145c157bfb26bcef248417af47532ff7a0514552ffec6a4d6f91e597157a4c',
                 'plain retry at b142287c')
    verify_group(ROOT, [folder / f'{role}-c76eb208.json' for role in ('stock', 'observer')],
                 '2f97c357ab9e61f767ea3590092d49e13c152f4b5ec1f1987a75ef6253e0d7f3',
                 'plain retry at c76eb208')
    suffix = CURRENT_SUFFIX if require_current else ''
    if require_current:
        verify_group(ROOT, [folder / f'{role}{suffix}.json' for role in ('stock', 'observer')],
                     '8d5ca4acfbe1f986266d97b0b9237d6aa8c9c03120f258f29e1f2418a3699bf1',
                     'current plain-retry comparison')
    ids = validate_original(json.loads((folder / 'original.json').read_bytes()))
    outcomes = None
    for variant in ('stock', 'observer'):
        record = json.loads((folder / f'{variant}{suffix}.json').read_bytes())
        observed = validate_native(record, variant, require_current=require_current)
        require(ids.isdisjoint(observed), 'plain-retry process reused across binaries')
        ids.update(observed)
        rows = [row['rows'] for row in record['results']]
        require(outcomes is None or rows == outcomes, 'plain-retry observer changed client or peer work')
        outcomes = copy.deepcopy(rows)
    return len(ids)


if __name__ == '__main__':
    print(verify(), 'original/stock/observer plain-retry processes verified.')
