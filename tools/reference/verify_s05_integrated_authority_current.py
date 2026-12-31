"""Verify the current-source S05 signed integrated authority pair."""

import hashlib
import json
from pathlib import Path
import re
import subprocess

from committed_sources import source_digests
from compare_policy_lists import require
from compare_resolver_validation import same_record
from reviewed_evidence import verify_group
from runtime_source import capture_runtime_source, validate_runtime_source
from verify_s05_gap_evidence import ARCHIVE_SHA, FOLDER as FROZEN_RESULTS, validate_integrated_build


ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'evidence/s05/integrated-current-e9f2c737'
CAPTURE_COMMIT = 'e9f2c737cbf198569c15945f2f19ea7e67d2c62d'
GROUP_SHA = '1110d04bcfc5c75a66bc993e2cb59b59c091621ecebdd6a747f8dae6a5f02640'
SOURCE_PATHS = {
    'tools/reference/replay_s05_integrated.py',
    'tools/reference/replay_signed_routes.py',
    'tools/reference/replay_daemon_dnssec.py',
    'tools/resolver-spike/Cargo.lock',
}
FIXTURE_PATHS = {
    f'evidence/s05/resolver-{name}-{kind}.json'
    for name in ('iterative', 'validation', 'signed-stale', 'signed-stale-expiry',
                 'signed-stale-retry', 'signed-stale-aaaa')
    for kind in ('inputs', 'reference')
}
PROJECT_TARGETS = {
    'tdns_authority', 'tdns_cache', 'tdns_config', 'tdns_engine', 'tdns_policy',
    'tdns_resolver', 'tdns_transport', 'tdns_wire', 'tdnsd', 'hickory_net',
    'hickory_proto', 'hickory_resolver', 'tdns-resolver-spike',
}
PEER_PATH = 'tools/resolver-spike'


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def verify(*, require_current=True):
    require(type(require_current) is bool, 'runtime qualification mode must be boolean')
    paths = sorted(FOLDER.glob('*.json'))
    require([path.name for path in paths] == ['build.json', 'integrated-a.json', 'integrated-b.json'],
            'current integrated authority evidence inventory differs')
    verify_group(ROOT, paths, GROUP_SHA, 'current-source integrated authority pair')
    verify_group(ROOT, sorted(FROZEN_RESULTS.glob('*.json')), ARCHIVE_SHA,
                 'frozen S05 integrated authority baseline')
    subprocess.run(['git', 'merge-base', '--is-ancestor', CAPTURE_COMMIT, 'HEAD'],
                   cwd=ROOT, check=True)
    build = json.loads((FOLDER / 'build.json').read_bytes())
    committed_sources = source_digests(ROOT, CAPTURE_COMMIT,
                                       SOURCE_PATHS | FIXTURE_PATHS | {'Cargo.lock'})
    peer_tree = git('rev-parse', f'{CAPTURE_COMMIT}:{PEER_PATH}')
    require(build['schema'] == 1 and build['source_commit'] == CAPTURE_COMMIT
            and build['case_ids'] == ['S05-VALIDATION', 'S05-STALE-001', 'S05-STALE-002']
            and build['rustc'].startswith('rustc 1.99.1 ')
            and build['cargo_lock_sha256'] == committed_sources['Cargo.lock']
            and re.fullmatch(r'[a-f0-9]{64}', build['peer_lock_sha256'])
            and build['peer_lock_sha256'] == committed_sources['tools/resolver-spike/Cargo.lock']
            and build['peer']['tree'] == peer_tree,
            'current integrated authority build identity differs')
    if require_current:
        require(build['cargo_lock_sha256'] == sha256(ROOT / 'Cargo.lock')
                and build['peer_lock_sha256'] == sha256(ROOT / 'tools/resolver-spike/Cargo.lock')
                and git('rev-parse', f'HEAD:{PEER_PATH}') == peer_tree
                and not git('status', '--porcelain', '--untracked-files=all', '--', PEER_PATH),
                'current integrated authority sources or validation peer changed')
    validate_runtime_source(build['runtime_source'], ROOT, CAPTURE_COMMIT,
                            require_current=require_current)
    require(build['runtime_source'] == capture_runtime_source(ROOT, CAPTURE_COMMIT),
            'current integrated authority runtime snapshot differs')
    require(build['source_sha256'].keys() == SOURCE_PATHS | FIXTURE_PATHS,
            'current integrated authority source inventory differs')
    for path, digest in build['source_sha256'].items():
        require(digest == committed_sources[path]
                and (not require_current or digest == sha256(ROOT / path)),
                'current integrated authority input changed: ' + path)

    for role, expected_features, target in (
            ('daemon', ['tdns-resolver/fixture-roots'], 'tdnsd'),
            ('peer', ['validation'], 'tdns-resolver-spike')):
        item = build[role]
        require(item['profile'] == 'dev' and item['features'] == expected_features
                and all(re.fullmatch(r'[a-f0-9]{64}', item[key])
                        for key in ('binary_sha256', 'compiler_messages_sha256', 'build_log_sha256')),
                'current integrated authority build role differs')
        artifacts = item['project_artifacts']
        expected_targets = PROJECT_TARGETS - ({'tdns-resolver-spike'} if role == 'daemon' else {'tdnsd'})
        require({row['target'] for row in artifacts} == expected_targets
                and len(artifacts) == len(expected_targets)
                and all(row == dict(manifest=row['manifest'], target=row['target'], fresh=False)
                        for row in artifacts)
                and any(row['target'] == target for row in artifacts),
                'current integrated authority project rebuild differs')
    require(build['daemon']['binary_sha256'] != build['peer']['binary_sha256'],
            'current integrated authority daemon and peer images collide')
    require(build['capture'] == {
        'repetitions': 2, 'authority_controls_per_run': 47, 'result_lines_per_run': 109,
        'namespace': 'fresh user and network namespace; loopback only',
        'candidate_build_target': 'isolated ignored reference target',
    }, 'current integrated authority capture scope differs')

    records = [json.loads((FOLDER / f'integrated-{part}.json').read_bytes()) for part in 'ab']
    for part, record in zip('ab', records, strict=True):
        validate_integrated_build(record, build['daemon']['binary_sha256'],
                                  build['peer']['binary_sha256'], require_current=require_current)
        require(record['source_commit'] == CAPTURE_COMMIT
                and build['reports'][f'integrated-{part}.json']
                == sha256(FOLDER / f'integrated-{part}.json'),
                'current integrated authority report binding differs')
        expected = json.loads((FROZEN_RESULTS / f'integrated-{part}.json').read_bytes())
        require(same_record(record['results'], expected['results']),
                'current integrated authority result differs from the frozen baseline')
    first, second = records
    require(set(first['process_ids']).isdisjoint(second['process_ids'])
            and first['daemon_sha256'] == second['daemon_sha256']
            and first['peer_sha256'] == second['peer_sha256']
            and first['results'] == second['results'],
            'independent current integrated authority runs differ')
    return dict(capture_commit=CAPTURE_COMMIT, runs=2, authority_controls=94,
                result_lines_per_run=109, review_status='independent review pending')


if __name__ == '__main__':
    print(verify(), 'Current-source signed integrated authority pair passed. Full S05 qualification remains open.')
