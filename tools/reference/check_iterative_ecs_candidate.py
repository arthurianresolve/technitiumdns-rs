"""Offline integrity and outcome check for the native iterative ECS replay."""

import hashlib
import subprocess

from compare_policy_lists import require
from compare_resolver_validation import same_record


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
SOURCE_COMMIT = 'fdd2d610be54a3123689027bcb6188b2b65f7f36'
SOURCES = (
    'tools/reference/replay_iterative_unsolicited_ecs.py',
    'tools/resolver-spike/src/validation_trials/reference_peer.rs',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/child.rs',
    'crates/tdns-resolver/src/native.rs',
    'Cargo.lock',
)


def validate(report, root):
    require(report['case'] == 'S05-ECS-001'
            and report['source_commit'] == SOURCE_COMMIT
            and set(report['source_sha256']) == set(SOURCES)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', SOURCE_COMMIT, 'HEAD'],
                               cwd=root, check=False, capture_output=True).returncode == 0
            and all(len(report[key]) == 64 and bytes.fromhex(report[key])
                    for key in ('daemon_executable_sha256', 'peer_executable_sha256')),
            'iterative ECS candidate identity or executable digest changed')
    for path, digest in report['source_sha256'].items():
        require(hashlib.sha256((root / path).read_bytes()).hexdigest() == digest,
                f'iterative ECS candidate source changed: {path}')
        recorded = subprocess.run(['git', 'show', f'{SOURCE_COMMIT}:{path}'], cwd=root,
                                  check=False, capture_output=True)
        require(recorded.returncode == 0
                and hashlib.sha256(recorded.stdout).hexdigest() == digest,
                f'iterative ECS candidate source was not committed: {path}')
    require(len(report['profiles']) == 2, 'iterative ECS candidate profile count changed')
    for validating, profile in zip((False, True), report['profiles'], strict=True):
        failure = {'rcode': 2, 'ad': False, 'answers': [],
                   'client_ecs': None, 'ede': []}
        expected = {
            'validation': validating,
            'normal_peer_path': DNSSEC_PATH if validating else PATH,
            'normal_reply': {'rcode': 0, 'ad': validating,
                             'answers': [1, 46] if validating else [1],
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
        require(same_record(profile, expected),
                f'iterative ECS candidate validation={validating} outcome changed')
