"""Verify selected cache entries against the paired-view BIND schedule."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import check_bind_ipv6_forwarding as bind
from compare_policy_lists import require
from runtime_source import capture_runtime_source, same_runtime_source


ROOT = bind.ROOT
POOL = Path('crates/tdns-resolver/src/pool.rs')
PROBE = Path('tools/reference/bind_ecs_cache_observer.rs')
PROVENANCE_FIELDS = ('runtime_source', 'fixtures', 'named_sha256', 'named_version', 'named_build',
                     'ecs_family', 'paired_views')
TRIAL_IDENTITIES = ('named_pid', 'daemon_pid', 'namespace', 'outer_namespace')


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def committed(revision, path):
    return subprocess.check_output(['git', 'show', f'{revision}:{path}'], cwd=ROOT).decode()


def overlay(source, probe):
    """Wrap the production entry point and preserve the original request on a cache hit."""
    address = '    pub async fn lookup_with_address('
    request = '    pub async fn lookup_with_request('
    anchor = address
    if request in source:
        anchor = request
        signature = (address + '\n        &self,\n        key: Key,\n        address: Option<std::net::IpAddr>,\n'
                     '        ingress_deadline: Instant,\n')
        updated = signature.replace(address, request) + '        request: &Datagram,\n        server_limit: u16,\n'
        call = '.lookup_before_observation(key.clone(), address, ingress_deadline)'
        require(source.count(updated) == probe.count(signature) == probe.count(call) == 1,
                'request-aware ECS cache lookup hook differs')
        probe = probe.replace(signature, updated).replace(call, call[:-1] + ', request, server_limit)')
    else:
        # Older evidence used the address-only production method.
        require('#[cfg(test)]\n' + address not in source, 'ECS observer would wrap a test-only lookup')
    require(source.count(anchor) == 1, 'ECS cache lookup hook differs')
    return source.replace(anchor, '    async fn lookup_before_observation(') + '\n' + probe


def check_snapshots(trial, family):
    network = '0.0.0.0/0' if family == 4 else '::/0'
    require(len(trial['cache']) == len(trial['reads']), 'missing cache snapshots')
    for index, (read, row) in enumerate(zip(trial['reads'], trial['cache'], strict=True)):
        # The runner configures the ordinary backend first and the strict
        # backend second. Query order is independent of route assignment.
        route = int(read['strict'])
        diagnostic = read['strict'] and trial['scenario'] in ('mixed_bad_pq', 'pqonly_bad_pq')
        expected = dict(pid=trial['daemon_pid'], client=read['client_ecs'], route=route,
                        entries=min(index + 1, 2), failures=0, flights=0, selected=dict(
                            route=route, network=network, covering=True, scope=0, fresh=True,
                            ttl=5 if diagnostic else 60, diagnostic=diagnostic,
                            stale_allowed=not diagnostic, retry_set=False,
                            cached_hit=read['phase'] == 'warm'))
        require(json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True),
                f"{trial['scenario']}/{read['phase']}: selected BIND cache entry differs")


def verify(record, *, require_current=True):
    require(record['case'] == 'S05-ECS-001', 'BIND ECS cache case differs')
    for role in ('stock', 'observer'):
        require(len({(p[role]['source_commit'], p[role]['daemon_sha256'])
                     for p in record['families']}) == 1, 'BIND ECS cache build differs across families')
    for family, pair in zip((4, 6), record['families'], strict=True):
        stock, observer = pair['stock'], pair['observer']
        bind.verify(stock, require_current=require_current)
        bind.verify(observer, require_current=require_current)
        require(all(observer[field] == stock[field] for field in PROVENANCE_FIELDS)
                and stock['paired_views'] is True and stock['ecs_family'] == family
                and observer['daemon_sha256'] != stock['daemon_sha256'],
                'BIND ECS cache stock or observer identity differs')
        revision = observer['source_commit']
        source = overlay(committed(revision, POOL), committed(revision, PROBE))
        require(hashlib.sha256(source.encode()).hexdigest() == record['overlay_sha256'],
                'BIND ECS cache overlay differs')
        processes = {row[key] for row in stock['trials'] for key in TRIAL_IDENTITIES[:2]}
        for observed, control in zip(observer['trials'], stock['trials'], strict=True):
            ignored = (*TRIAL_IDENTITIES, 'cache')
            require({k: v for k, v in observed.items() if k not in ignored}
                    == {k: v for k, v in control.items() if k not in ignored},
                    'BIND ECS cache observation changed client or peer behavior')
            require(not processes.intersection(observed[key] for key in TRIAL_IDENTITIES[:2]),
                    'BIND ECS cache observation reused a stock process')
            check_snapshots(observed, family)


def observe(named, daemon, stock):
    runner = Path(bind.__file__).resolve()
    env = dict(os.environ, TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net'))
    trials = []
    for control in stock['trials']:
        command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B',
                   runner, '--named', named, '--daemon', daemon, '--child', control['mode'],
                   '--scenario', control['scenario'], '--ecs-family', str(stock['ecs_family']),
                   '--paired-views', '--require-hybrid', '--observe-cache']
        if control['strict']:
            command.append('--strict')
        trials.append(json.loads(subprocess.check_output(command, timeout=25, env=env)))
    return trials


def capture(named, stock_paths):
    commit = git('rev-parse', 'HEAD')
    runtime = capture_runtime_source(ROOT, commit)
    paths = ['tools/reference', str(bind.FIXTURES.relative_to(ROOT))]
    require(not git('status', '--porcelain', '--untracked-files=all', '--', *paths),
            'commit BIND ECS cache tools and fixtures before measuring')
    reference_tools = git('rev-parse', f'{commit}:tools/reference')
    stock_records = [json.loads(path.read_bytes()) for path in stock_paths]
    named_digest = bind.sha256(named)
    for stock in stock_records:
        bind.verify(stock)
        require(stock['named_sha256'] == named_digest and
                same_runtime_source(ROOT, stock['source_commit'], commit)
                and stock.get('paired_views') is True, 'BIND ECS stock executable or runtime differs')
    with tempfile.TemporaryDirectory(prefix='tdns-bind-cache-') as scratch:
        worktree = Path(scratch) / 'source'
        git('worktree', 'add', '--detach', str(worktree), commit)
        try:
            target = worktree / POOL
            instrumented = overlay(target.read_text(), (worktree / PROBE).read_text())
            target.write_text(instrumented)
            daemon = bind.build_daemon(worktree)
            daemon_digest = bind.sha256(daemon)
            pairs = []
            for stock in stock_records:
                observer = dict(stock, source_commit=commit, reference_tools_tree=reference_tools,
                                daemon_sha256=daemon_digest, trials=observe(named, daemon, stock))
                pairs.append(dict(stock=stock, observer=observer))
            require(bind.sha256(daemon) == daemon_digest and bind.sha256(named) == named_digest
                    and git('rev-parse', 'HEAD') == commit
                    and not git('status', '--porcelain', '--untracked-files=all', '--', *paths),
                    'BIND ECS cache sources or executables changed')
            record = dict(case='S05-ECS-001', overlay_sha256=bind.sha256(target), families=pairs)
            verify(record)
            return record
        finally:
            git('worktree', 'remove', '--force', str(worktree))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--named', required=True, type=Path)
    parser.add_argument('--stock', required=True, nargs=2, type=Path, metavar=('IPV4', 'IPV6'))
    args = parser.parse_args()
    print(json.dumps(capture(args.named.resolve(), args.stock), separators=(',', ':')))
