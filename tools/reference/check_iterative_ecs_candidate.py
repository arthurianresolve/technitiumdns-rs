"""Offline integrity and outcome check for the native iterative ECS replay."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess

from compare_policy_lists import require
from compare_resolver_validation import same_record


ROOT = Path(__file__).resolve().parents[2]
PATH = [['127.0.0.12:53', 'com.', 2],
        ['127.0.0.13:53', 'example.com.', 2],
        ['127.0.0.14:53', 'lab.example.com.', 2],
        ['127.0.0.15:53', 'lab.example.com.', 1]]
DNSSEC_PATH = PATH + [
    ['127.0.0.15:53', 'lab.example.com.', 48],
    ['127.0.0.14:53', 'lab.example.com.', 43],
    ['127.0.0.14:53', 'example.com.', 48],
    ['127.0.0.13:53', 'example.com.', 43],
    ['127.0.0.13:53', 'com.', 48],
    ['127.0.0.12:53', 'com.', 43],
    ['127.0.0.12:53', '.', 48],
]
HISTORICAL_COMMIT = 'fdd2d610be54a3123689027bcb6188b2b65f7f36'
SIGNATURE_COMPLETE_COMMIT = '7183ae8e74a50e4de949d1abe990145f39de56af'
HISTORICAL_SOURCES = (
    'tools/reference/replay_iterative_unsolicited_ecs.py',
    'tools/resolver-spike/src/validation_trials/reference_peer.rs',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/child.rs',
    'crates/tdns-resolver/src/native.rs',
    'Cargo.lock',
)
SOURCES = HISTORICAL_SOURCES + (
    'tools/reference/capture_native_iterative_ecs.sh',
    'tools/reference/check_iterative_ecs_candidate.py',
    'tools/reference/replay_daemon_dnssec.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/policy_report_wire.py',
    'tools/reference/compare_policy_lists.py',
    'tools/resolver-spike/Cargo.toml',
    'tools/resolver-spike/Cargo.lock',
    'crates/tdns-resolver/src/backend/diagnostics.rs',
    'crates/tdns-resolver/src/config.rs',
    'crates/tdns-resolver/src/lib.rs',
    'crates/tdns-resolver/src/reply.rs',
    'crates/tdns-cache/src/lib.rs',
    'crates/tdns-cache/src/ecs_cache.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/main.rs',
    'Cargo.toml',
    'evidence/s05/resolver-iterative-unsolicited-ecs-inputs.json',
    'evidence/s05/resolver-iterative-unsolicited-ecs-reference.json',
)
PRE_UDP_SOURCES = SOURCES
SOURCES = PRE_UDP_SOURCES + (
    'crates/tdns-resolver/src/backend/udp.rs',
    'crates/tdns-wire/src/datagram.rs',
    'crates/tdns-wire/src/datagram/ecs_wire.rs',
    'crates/tdns-wire/src/datagram/policy.rs',
    'crates/tdns-resolver/Cargo.toml',
    'crates/tdns-cache/Cargo.toml',
    'crates/tdns-wire/Cargo.toml',
    'crates/tdnsd/Cargo.toml',
)
CONTROLS = (
    'warm client answer admitted',
    'warm peer work introduced',
    'peer ECS scope changed',
    'normal signed control lost AD',
    'normal unchecked RRSIG removed',
    'normal client response DO cleared',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_committed_sources(root):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=root, text=True).strip()
    require(not dirty, 'iterative ECS replay sources have uncommitted changes')
    for path in SOURCES:
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=root,
                              check=False, capture_output=True)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == sha(root / path),
                f'iterative ECS replay source not committed: {path}')
    return commit


def validate_profile(profile, validating, *, signature_complete):
    failure = {'rcode': 2, 'ad': False, 'answers': [],
               'client_ecs': None, 'ede': []}
    expected = {
        'validation': validating,
        'normal_peer_path': DNSSEC_PATH if validating else PATH,
        'normal_reply': {'rcode': 0, 'ad': validating,
                         'answers': [1, 46] if validating or signature_complete else [1],
                         'address': '192.0.2.1', 'client_ecs': None},
        'invalid_peer_path': PATH,
        'cold_peer_requests': 4, 'warm_peer_requests': 0,
        'post_expiry_peer_requests': 1,
        'cold_client_source': '127.0.0.31',
        'warm_client_source': '127.0.0.32',
        'post_expiry_client_source': '127.0.0.32',
        'cold_reply': failure, 'warm_reply': failure,
        'post_expiry_reply': failure,
        'peer_response_ecs': {'family': 1, 'source': 24, 'scope': 24,
                              'address': '198.51.100.0'},
    }
    if signature_complete:
        expected['normal_reply']['do'] = True
    require(same_record(profile, expected),
            f'iterative ECS candidate validation={validating} outcome changed')


def negative_controls(profiles, *, signature_complete):
    mutations = (
        lambda rows: rows[0].__setitem__(
            'warm_reply', {'rcode': 0, 'ad': False, 'answers': [1],
                           'client_ecs': None, 'ede': []}),
        lambda rows: rows[0].__setitem__('warm_peer_requests', 1),
        lambda rows: rows[0]['peer_response_ecs'].__setitem__('scope', 0),
        lambda rows: rows[1]['normal_reply'].__setitem__('ad', False),
        lambda rows: rows[0]['normal_reply'].__setitem__('answers', [1]),
        lambda rows: rows[0]['normal_reply'].__setitem__('do', False),
    )
    for label, change in zip(CONTROLS, mutations, strict=True):
        bad = copy.deepcopy(profiles)
        change(bad)
        try:
            for validating, profile in zip((False, True), bad, strict=True):
                validate_profile(profile, validating,
                                 signature_complete=signature_complete)
        except ValueError as error:
            require('outcome changed' in str(error),
                    f'iterative ECS negative control {label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'iterative ECS negative control accepted: {label}')


def validate(report, root, *, require_current=True):
    commit = report['source_commit']
    signature_complete = subprocess.run(
        ['git', 'merge-base', '--is-ancestor', SIGNATURE_COMPLETE_COMMIT, commit],
        cwd=root, check=False, capture_output=True).returncode == 0
    sources = SOURCES if require_current else (
        HISTORICAL_SOURCES if commit == HISTORICAL_COMMIT else None)
    source_set = set(report['source_sha256'])
    source_set_valid = (source_set == set(sources) if sources is not None else
                        source_set in (set(PRE_UDP_SOURCES), set(SOURCES)))
    require(report['case'] == 'S05-ECS-001'
            and source_set_valid
            and (not require_current or signature_complete)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=root, check=False, capture_output=True).returncode == 0
            and all(len(report[key]) == 64 and bytes.fromhex(report[key])
                    for key in ('daemon_executable_sha256', 'peer_executable_sha256')),
            'iterative ECS candidate identity or executable digest changed')
    for path, digest in report['source_sha256'].items():
        recorded = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=root,
                                  check=False, capture_output=True)
        require(recorded.returncode == 0
                and hashlib.sha256(recorded.stdout).hexdigest() == digest
                and (not require_current or sha(root / path) == digest),
                f'iterative ECS candidate source changed or was not committed: {path}')
    if require_current:
        ids = report['process_ids']
        require(len(ids) == 5 and all(type(pid) is int and pid > 0 for pid in ids)
                and len(set(ids)) == 5,
                'iterative ECS candidate runner or peer process identity differs')
        require(report['controls_rejected'] == list(CONTROLS),
                'iterative ECS candidate control list differs')
    require(len(report['profiles']) == 2, 'iterative ECS candidate profile count changed')
    for validating, profile in zip((False, True), report['profiles'], strict=True):
        validate_profile(profile, validating,
                         signature_complete=signature_complete)
    if require_current:
        negative_controls(report['profiles'], signature_complete=signature_complete)


def compare_independent(first_path, second_path, root, *, require_current=True):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate(first, root, require_current=require_current)
    validate(second, root, require_current=require_current)
    require(not set(first['process_ids']) & set(second['process_ids']),
            'iterative ECS independent process IDs reused')
    first_normalized = {key: value for key, value in first.items() if key != 'process_ids'}
    second_normalized = {key: value for key, value in second.items() if key != 'process_ids'}
    require(first_normalized == second_normalized,
            'iterative ECS independent normalized observations differ')
    return {'case': first['case'], 'source_commit': first['source_commit'],
            'daemon_executable_sha256': first['daemon_executable_sha256'],
            'peer_executable_sha256': first['peer_executable_sha256'],
            'first_sha256': sha(first_path), 'second_sha256': sha(second_path),
            'process_ids': first['process_ids'] + second['process_ids'],
            'controls_rejected': first['controls_rejected']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--check-sources', action='store_true')
    action.add_argument('--report', type=Path)
    action.add_argument('--historical-report', type=Path)
    action.add_argument('--compare', nargs=2, type=Path, metavar=('FIRST', 'SECOND'))
    args = parser.parse_args()
    if args.check_sources:
        print(check_committed_sources(ROOT))
    elif args.report:
        validate(json.loads(args.report.read_bytes()), ROOT)
        print('Current iterative ECS candidate evidence verified offline.')
    elif args.historical_report:
        validate(json.loads(args.historical_report.read_bytes()), ROOT,
                 require_current=False)
        print('Historical iterative ECS candidate source blobs verified offline.')
    else:
        print(json.dumps(compare_independent(*args.compare, ROOT), indent=2))


if __name__ == '__main__':
    main()
