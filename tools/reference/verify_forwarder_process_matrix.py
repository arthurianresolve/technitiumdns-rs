"""Verify the source-current 162-process S05 integrated forwarder matrix."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
from unittest.mock import patch

from committed_sources import source_digests
from compare_policy_lists import require
from compare_resolver_validation import same_record
from observe_cache import verify_pair
import replay_native_ecs_zero_denial as denial_replay
from replay_native_ecs_zero_denial import inputs_and_reference, verify_export
from runtime_qualification import qualify_runtime_source
from runtime_source import same_release_runtime_source, same_runtime_source
from verify_s05_gap_evidence import FOLDER as FROZEN_RESULTS, validate_integrated_build
from verify_s05_integrated_authority_current import FIXTURE_PATHS, SOURCE_PATHS
from verify_s05_signed_ecs_current import PROJECT_TARGETS as ECS_PROJECT_TARGETS
from verify_s05_signed_ecs_current import validate_current_peer_work
from check_signed_ecs_overlap import PROBE as ECS_PROBE
from check_signed_ecs_overlap import POOL as ECS_POOL
from check_signed_ecs_overlap import verify as verify_signed_ecs
import check_signed_ecs_overlap as signed_ecs_checker
from observe_bind_ecs_views import committed, overlay


ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'evidence/s05/integrated-forwarder-current-397c3926'
MANIFEST = FOLDER / 'manifest.json'
CAPTURE_COMMIT = '397c3926ff53bf5f7d2b96653a407d2a08191334'
MANIFEST_SHA256 = 'a7cae5584cca0d6545f0956429b5527d211d9659334d589649fc3f76060e1b6c'
AUTHORITY_CASES = ['S05-VALIDATION', 'S05-STALE-001', 'S05-STALE-002']
SIGNED_RECORDS = tuple(
    f'ecs-{transport}-{schedule}.json'
    for transport in ('dot', 'doh')
    for schedule in ('exact', 'overlap', 'zero-cap')
)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def read(path):
    return json.loads(path.read_bytes())


def pending_rrsig_differences(records):
    require(type(records) is list and len(records) == 2,
            'current integrated authority replay count differs')
    differences = [
        [line for line in record['results']
         if type(line) is str and line.startswith('Pending RRSIG difference ')]
        for record in records
    ]
    require(len(differences[0]) == len(differences[1]) == 32
            and differences[0] == differences[1],
            'current integrated authority RRSIG difference observations differ')
    return len(differences[0])


def _check_manifest_inventory(manifest):
    expected = manifest.get('files_sha256')
    require(type(expected) is dict and expected and
            all(type(path) is str and type(digest) is str and
                re.fullmatch(r'[a-f0-9]{64}', digest) is not None
                for path, digest in expected.items()),
            'current process matrix file inventory is malformed')
    actual_paths = {
        path.relative_to(FOLDER).as_posix()
        for path in FOLDER.rglob('*') if path.is_file() and path != MANIFEST
    }
    require(actual_paths == set(expected),
            'current process matrix file inventory differs')
    for name, digest in expected.items():
        path = (FOLDER / name).resolve()
        require(path.is_relative_to(FOLDER.resolve()) and sha256(path) == digest,
                f'current process matrix evidence digest differs: {name}')


def _check_authority(source_commit):
    folder = FOLDER / 'authority'
    build = read(folder / 'build.json')
    require(build.get('schema') == 1 and build.get('source_commit') == source_commit
            and build.get('case_ids') == AUTHORITY_CASES
            and build.get('rustc', '').startswith('rustc 1.99.1 ')
            and build.get('cargo', '').startswith('cargo 1.99.1 '),
            'current integrated authority build identity differs')
    expected_sources = SOURCE_PATHS | FIXTURE_PATHS
    require(type(build.get('source_sha256')) is dict
            and set(build['source_sha256']) == expected_sources,
            'current integrated authority source inventory differs')
    committed = source_digests(ROOT, source_commit, expected_sources | {'Cargo.lock'})
    require(build['cargo_lock_sha256'] == committed['Cargo.lock']
            and build['peer_lock_sha256'] == committed['tools/resolver-spike/Cargo.lock']
            and all(build['source_sha256'][path] == committed[path]
                    and build['source_sha256'][path] == sha256(ROOT / path)
                    for path in expected_sources),
            'current integrated authority source or fixture digest differs')
    qualify_runtime_source(build.get('runtime_source'), ROOT, source_commit,
                           require_current=False)
    require(same_release_runtime_source(ROOT, source_commit, 'HEAD'),
            'current integrated authority runtime source is stale')

    daemon, peer = build.get('daemon'), build.get('peer')
    peer_tree = git('rev-parse', f'{source_commit}:tools/resolver-spike')
    require(type(daemon) is dict and type(peer) is dict
            and daemon.get('profile') == peer.get('profile') == 'dev'
            and daemon.get('features') == ['tdns-resolver/fixture-roots']
            and peer.get('features') == ['validation']
            and peer.get('tree') == peer_tree
            and git('rev-parse', 'HEAD:tools/resolver-spike') == peer_tree
            and not git('status', '--porcelain', '--untracked-files=all', '--',
                        'tools/resolver-spike')
            and all(re.fullmatch(r'[a-f0-9]{64}', row.get('binary_sha256', ''))
                    for row in (daemon, peer))
            and daemon['binary_sha256'] != peer['binary_sha256'],
            'current integrated authority build roles or validation peer differ')
    for role, expected_targets in (
            (daemon, ECS_PROJECT_TARGETS - {'tdns-resolver-spike'}),
            (peer, ECS_PROJECT_TARGETS - {'tdnsd'} | {'tdns-resolver-spike'})):
        artifacts = role.get('project_artifacts')
        require(type(artifacts) is list
                and all(type(row) is dict for row in artifacts)
                and {row.get('target') for row in artifacts} == expected_targets
                and len(artifacts) == len(expected_targets)
                and all(row == dict(manifest=row.get('manifest'), target=row.get('target'),
                                    fresh=False) for row in artifacts)
                and all(row.get('fresh') is False for row in artifacts),
                'current integrated authority project rebuild differs')
        require(all(re.fullmatch(r'[a-f0-9]{64}', role.get(key, '')) for key in (
                    'compiler_messages_sha256', 'build_log_sha256'))
                and ('clean_log_sha256' not in role
                     or re.fullmatch(r'[a-f0-9]{64}', role['clean_log_sha256'])),
                'current integrated authority build log provenance differs')
    require(build.get('capture') == {
        'repetitions': 2,
        'authority_controls_per_run': 47,
        'result_lines_per_run': 109,
        'namespace': 'fresh user and network namespace; loopback only',
        'candidate_build_target': 'isolated ignored reference target',
    }, 'current integrated authority capture scope differs')

    records = []
    for part in 'ab':
        name = f'integrated-{part}.json'
        record = read(folder / name)
        validate_integrated_build(record, daemon['binary_sha256'], peer['binary_sha256'],
                                  require_current=False)
        require(record['source_commit'] == source_commit
                and build['reports'].get(name) == sha256(folder / name),
                'current integrated authority report binding differs')
        expected = read(FROZEN_RESULTS / name)
        require(same_record(record['results'], expected['results']),
                'current integrated authority result differs from the frozen baseline')
        records.append(record)
    first, second = records
    require(set(first['process_ids']).isdisjoint(second['process_ids'])
            and first['daemon_sha256'] == second['daemon_sha256']
            and first['peer_sha256'] == second['peer_sha256']
            and first['results'] == second['results'],
            'independent current integrated authority runs differ')
    return dict(process_ids=[pid for record in records for pid in record['process_ids']],
                pending_rrsig_differences=pending_rrsig_differences(records))


def _check_signed_ecs(source_commit):
    folder = FOLDER / 'signed-ecs'
    builds = read(folder / 'builds.json')
    require(type(builds) is list and len(builds) == 2
            and builds[0].get('binary_sha256') != builds[1].get('binary_sha256'),
            'current signed ECS stock and observer builds are missing or identical')
    source_pool = committed(source_commit, ECS_POOL)
    observer_pool = overlay(source_pool, committed(source_commit, ECS_PROBE))
    pool_digests = (hashlib.sha256(source_pool.encode()).hexdigest(),
                    hashlib.sha256(observer_pool.encode()).hexdigest())
    for build, pool_digest in zip(builds, pool_digests, strict=True):
        artifacts = build.get('project_artifacts')
        require(build.get('profile') == 'dev'
                and build.get('features') == ['tdns-resolver/fixture-roots']
                and build.get('pool_sha256') == pool_digest
                and all(re.fullmatch(r'[a-f0-9]{64}', build.get(key, ''))
                        for key in ('binary_sha256', 'compiler_messages_sha256',
                                    'build_log_sha256', 'clean_log_sha256', 'pool_sha256'))
                and type(artifacts) is list
                and all(type(row) is dict for row in artifacts)
                and {row.get('target') for row in artifacts}
                == ECS_PROJECT_TARGETS
                and len(artifacts) == len(ECS_PROJECT_TARGETS)
                and all(row.get('fresh') is False for row in artifacts),
                'current signed ECS build provenance differs')
    require(builds[0]['project_artifacts'] == builds[1]['project_artifacts'],
            'current signed ECS project packages were not identically rebuilt')

    pids = set()
    replies = snapshots = 0
    for name in SIGNED_RECORDS:
        record = read(folder / name)
        transport, schedule = name.removeprefix('ecs-').removesuffix('.json').split('-', 1)
        require(record.get('source_commit') == source_commit
                and record.get('transport') == transport
                and record.get('schedule') == schedule,
                'current signed ECS report source or schedule differs')
        qualify_runtime_source(record.get('runtime_source'), ROOT, source_commit,
                               require_current=False)
        require(same_release_runtime_source(ROOT, source_commit, 'HEAD'),
                'current signed ECS runtime source is stale')
        require(record['stock']['daemon_sha256'] == builds[0]['binary_sha256']
                and record['observer']['daemon_sha256'] == builds[1]['binary_sha256']
                and record['overlay_sha256'] == builds[1]['pool_sha256'],
                'current signed ECS build role differs')
        # The signed-ECS helper requires capture ancestry even in archived
        # mode. Use the original repository's shared Git history when this
        # checker is exercised from an earlier source fixture worktree.
        with patch.object(signed_ecs_checker, 'ROOT', Path(__file__).resolve().parents[2]):
            verify_signed_ecs(record, require_current=False)
        for role in ('stock', 'observer'):
            for trial in record[role]['trials']:
                pid = trial['daemon_pid']
                require(type(pid) is int and pid > 0 and pid not in pids,
                        'current signed ECS daemon identity was reused')
                pids.add(pid)
                validate_current_peer_work(trial, schedule)
                replies += len(trial['replies'])
                if role == 'observer':
                    snapshots += len(trial['cache'])
    require(len(pids) == 64 and replies == 512 and snapshots == 256,
            'current signed ECS process, reply, or snapshot total differs')
    return list(pids)


def _check_denial(source_commit):
    folder = FOLDER / 'denial'
    build = read(folder / 'build.json')
    require(build.get('schema') == 1 and build.get('source_commit') == source_commit
            and build.get('observer_source_commit') == source_commit
            and build.get('features') == build.get('observer_features') == 'default'
            and all(re.fullmatch(r'[a-f0-9]{64}', build.get(key, '')) for key in (
                'stock_binary_sha256', 'observer_binary_sha256',
                'stock_build_artifacts_sha256', 'stock_build_log_sha256',
                'stock_clean_log_sha256', 'observer_build_artifacts_sha256',
                'observer_build_log_sha256', 'observer_clean_log_sha256',
                'observer_probe_sha256', 'instrumented_pool_sha256'))
            and build['stock_binary_sha256'] != build['observer_binary_sha256'],
            'current denial build provenance differs')
    qualify_runtime_source(build.get('runtime_source'), ROOT, source_commit,
                           require_current=False)
    require(same_release_runtime_source(ROOT, source_commit, 'HEAD'),
            'current denial runtime source is stale')
    probe, pool = [subprocess.check_output(['git', 'show', f'{source_commit}:{path}'], cwd=ROOT)
                   for path in ('tools/reference/cache_observer.rs',
                                'crates/tdns-resolver/src/pool.rs')]
    from observe_cache import instrumented_source
    expected_pool = instrumented_source(pool.decode(), probe.decode()).encode()
    require(build['observer_probe_sha256'] == hashlib.sha256(probe).hexdigest()
            and build['instrumented_pool_sha256'] == hashlib.sha256(expected_pool).hexdigest(),
            'current denial observer overlay differs')
    spec, original = inputs_and_reference()
    stock_paths = [folder / f'candidate-{part}.json' for part in 'ab']
    stock = [read(path) for path in stock_paths]
    comparison = read(folder / 'comparison.json')
    require(comparison['source_commit'] == source_commit
            and comparison['daemon_executable_sha256'] == build['stock_binary_sha256']
            and comparison['process_ids'] == [report['process_id'] for report in stock]
            and all(report['provenance']['source_commit'] == source_commit
                    and report['provenance']['daemon_executable_sha256']
                    == build['stock_binary_sha256'] for report in stock),
            'current denial stock report build differs')
    cache = read(folder / 'cache.json')
    require(type(cache) is list and len(cache) == 2
            and all(item.get('binary') == build['observer_binary_sha256']
                    and item.get('source') == source_commit for item in cache),
            'current denial observer report build differs')
    # The capture commit is newer than the S05 source fixture used by this
    # verifier's regression tests. Resolve its Git objects through the primary
    # checkout while keeping all public evidence paths in the selected fixture.
    with patch.object(denial_replay, 'ROOT', Path(__file__).resolve().parents[2]):
        verify_export(folder, spec, original, require_current=False)
        verify_pair(folder / 'cache.json', spec, stock_paths)
    pids = comparison['process_ids'] + [item['pid'] for item in cache]
    require(len(pids) == 4 and len(set(pids)) == 4
            and all(type(pid) is int and pid > 0 for pid in pids)
            and sum(len(item['rows']) for item in cache) == 16,
            'current denial process or publication total differs')
    return pids


def process_ids():
    authority = _check_authority(CAPTURE_COMMIT)
    signed_ecs = _check_signed_ecs(CAPTURE_COMMIT)
    denial = _check_denial(CAPTURE_COMMIT)
    result = authority['process_ids'] + signed_ecs + denial
    require(len(result) == len(set(result)) == 162,
            'current integrated forwarder process matrix is incomplete or reused')
    return result, authority['pending_rrsig_differences']


def verify(capture, *, expected_source, excluded_pids=()):
    require(type(capture) is dict
            and capture.get('path') == 'evidence/s05/integrated-forwarder-current-397c3926/manifest.json'
            and capture.get('source_commit') == CAPTURE_COMMIT
            and capture.get('primary_process_count') == 162
            and re.fullmatch(r'[a-f0-9]{64}', capture.get('sha256', '')) is not None,
            'integrated-forwarder process matrix capture identity differs')
    require(sha256(MANIFEST) == MANIFEST_SHA256 == capture['sha256'],
            'integrated-forwarder process matrix manifest digest differs')
    manifest = read(MANIFEST)
    require(manifest.get('schema') ==
            'technitiumdns-rs.s05-integrated-forwarder-process-matrix.v1'
            and manifest.get('base_source_commit') == '0ef9624d0329a7646549caeaf776870ec897cfcc'
            and manifest.get('source_commit') == CAPTURE_COMMIT
            and manifest.get('primary_process_count') == 162
            and manifest.get('runtime_changed_paths') == [
                'crates/tdns-resolver/src/pool.rs', 'crates/tdnsd/src/main.rs']
            and manifest.get('authority') == dict(
                runs=2, processes=94, controls=94, result_lines_per_run=109,
                build='authority/build.json')
            and manifest.get('signed_ecs') == dict(
                schedules=6, processes=64, replies=512, observer_snapshots=256,
                folder='signed-ecs')
            and manifest.get('denial') == dict(
                stock_processes=2, observer_processes=2, cache_publications=16,
                folder='denial'),
            'integrated-forwarder process matrix manifest scope differs')
    _check_manifest_inventory(manifest)
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', expected_source, CAPTURE_COMMIT],
                           cwd=ROOT).returncode == 0
            and same_runtime_source(ROOT, expected_source, CAPTURE_COMMIT)
            and same_release_runtime_source(ROOT, expected_source, 'HEAD'),
            'integrated-forwarder process matrix runtime source is stale')
    qualify_runtime_source(manifest.get('runtime_source'), ROOT, CAPTURE_COMMIT,
                           require_current=False)
    ids, pending_rrsig_differences = process_ids()
    require(set(ids).isdisjoint(excluded_pids),
            'current integrated forwarder process matrix reuses another campaign process')
    return dict(capture_commit=CAPTURE_COMMIT, processes=len(ids),
                authority_controls=94, signed_ecs_replies=512,
                signed_ecs_snapshots=256, denial_publications=16,
                pending_rrsig_differences=pending_rrsig_differences,
                review_status='independent review pending')


if __name__ == '__main__':
    ref = dict(path='evidence/s05/integrated-forwarder-current-397c3926/manifest.json',
               source_commit=CAPTURE_COMMIT, primary_process_count=162,
               sha256=MANIFEST_SHA256)
    print(verify(ref, expected_source='4e8cfc5057f68801129fef313baab7bddb28d4f9'))
