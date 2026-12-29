"""Measure the cache entry returned to each signed DoH ECS client in S05-ECS-001."""

import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess

from compare_policy_lists import require
from runtime_source import same_runtime_source
from signed_doh_ecs_record import ROOT, combine, fixtures, sha, verify

POOL = Path('crates/tdns-resolver/src/pool.rs')
REPLY = Path('crates/tdns-resolver/src/reply.rs')
PROBE = Path('tools/reference/signed_doh_cache_observer.rs')
MARKER = 'synthetic-signed-doh-cache '


def overlay(path, source, probe):
    if path == POOL:
        anchor = '    pub async fn lookup_with_address('
        require(source.count(anchor) == 1, 'signed DoH cache lookup hook differs')
        return source.replace(anchor, '    async fn lookup_before_observation(') + '\n' + probe
    anchor = 'pub(super) struct Answer {\n    message: Message,'
    require(source.count(anchor) == 1, 'signed DoH cached message field differs')
    return source.replace(anchor, anchor.replace('    message:', '    pub(super) message:'))


def instrument(directory):
    require(directory.resolve() != ROOT and (directory / '.git').is_file(),
            'observer requires a separate Git worktree')
    for path in (POOL, REPLY):
        target = directory / path
        target.write_text(overlay(path, target.read_text(), (ROOT / PROBE).read_text()))


def check_cache(record, stock, *, require_current=True):
    replay = record['replay']
    verify(replay, require_current=require_current)
    verify(stock, require_current=require_current)
    family = replay['ecs_family']
    spec, _, _, _ = fixtures(family)
    require(family == stock['ecs_family'] and replay.get('transport_family', 4) == stock.get('transport_family', 4)
            and same_runtime_source(ROOT, replay['source_commit'], stock['source_commit'])
            and replay['binary_sha256']['peer'] == stock['binary_sha256']['peer']
            and replay['binary_sha256']['runner'] == stock['binary_sha256']['runner']
            and replay['binary_sha256']['daemon'] != stock['binary_sha256']['daemon'],
            'observer differs from the stock runtime, peer or runner, or used the stock daemon')
    commit = replay['source_commit']
    probe = subprocess.check_output(['git', 'show', f'{commit}:{PROBE}'], cwd=ROOT, text=True)
    require(probe == (ROOT / PROBE).read_text(), 'signed DoH cache probe changed')
    digests = {}
    for path in (POOL, REPLY):
        source = subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT, text=True)
        digests[str(path)] = hashlib.sha256(overlay(path, source, probe).encode()).hexdigest()
    require(digests == record['overlay_sha256'], 'signed DoH cache overlay differs')
    for capture, stock_capture, rows in zip(replay['captures'], stock['captures'],
                                            record['snapshots'], strict=True):
        require([r['observation_sha256'] for r in capture['runs']] ==
                [r['observation_sha256'] for r in stock_capture['runs']],
                'cache observation changed client or peer behavior')
        trials = capture['runs'][2:]
        count = len(spec['queries'])
        require(len(rows) == count * len(trials), 'missing cache snapshots')
        for index, trial in enumerate(trials):
            keys = set()
            trial_rows = rows[index * count:(index + 1) * count]
            for query, row in zip(spec['queries'], trial_rows, strict=True):
                client = query['client_ecs']['address']
                unchecked = query['cd']
                diagnostic = not unchecked and trial['scenario'] == 'altered_signature_ecs'
                secure = not unchecked and not diagnostic
                prefix = spec['max_source']
                network = ipaddress.ip_network((client, prefix), strict=False)
                keys.add((unchecked, network))
                proof = 'Secure' if secure else 'Indeterminate'
                expected = dict(pid=trial['pid'], client=client, entries=len(keys),
                                failures=0, flights=0, selected=dict(
                                    network=str(network), scope=prefix, unchecked=unchecked,
                                    covering=True, proof=[[1, proof], [46, proof]], diagnostic=diagnostic,
                                    ttl=5 if diagnostic else 60, fresh=True, retry_set=False,
                                    stale_allowed=secure, cached_hit=query['phase'].startswith('warm_')))
                require(json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True),
                        f"{trial['scenario']}/{query['phase']}: selected cache entry differs: {row}")


def record_capture(directory, source, stock):
    replay = combine([directory / name for name in ('a.json', 'b.json')])
    rows = []
    for name in ('a.log', 'b.log'):
        rows.append([json.loads(line.split(MARKER, 1)[1])
                     for line in (directory / name).read_text().splitlines() if MARKER in line])
    record = dict(replay=replay, snapshots=rows,
                  overlay_sha256={str(path): sha(source / path) for path in (POOL, REPLY)})
    check_cache(record, stock)
    return record


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    modes.add_parser('instrument').add_argument('source', type=Path)
    capture = modes.add_parser('record')
    for arg in ('directory', 'source', 'stock'):
        capture.add_argument(arg, type=Path)
    args = parser.parse_args()
    if args.mode == 'instrument':
        instrument(args.source)
    else:
        print(json.dumps(record_capture(args.directory, args.source,
                                        json.loads(args.stock.read_bytes())), indent=2))
