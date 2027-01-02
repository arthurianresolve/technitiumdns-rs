"""Verify candidate-only DNSCrypt payload and Linux listener ownership observations."""

import argparse
import hashlib
import json
from pathlib import Path
import re

from committed_sources import source_digests
from compare_policy_lists import require
from runtime_qualification import qualify_runtime_source


ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'evidence/material-improvements/dnscrypt-ownership-current'
CASE = 'S01-RESOURCE-DNSCRYPT-LIFECYCLE'
SOURCES = ('crates/tdnsd/tests/dnscrypt_resources.rs',)
REPORTS = ('candidate-a.json', 'candidate-b.json')
CAPTURE_CONTROLLER = 'tools/reference/capture_dnscrypt_resources.py'
CAPTURE_INPUTS = (
    CAPTURE_CONTROLLER,
    'tools/run_workspace_tests.py',
    'tools/reference/verify_dnscrypt_resources.py',
    'tools/reference/committed_sources.py',
    'tools/reference/runtime_source.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/runtime_qualification.py',
    SOURCES[0],
)
LEGACY_CAPTURE_INPUTS = CAPTURE_INPUTS[:5]
REVALIDATABLE_CAPTURE_INPUTS = frozenset((
    'tools/reference/verify_dnscrypt_resources.py',
    # This helper validates the recorded runtime manifest during replay; it is
    # not part of the capture process. Current-source checks still run below.
    'tools/reference/runtime_source.py',
))
TEST_NAME = 's01_resource_dnscrypt_lifecycle_tracks_rotation_reply_and_listener_owners'
BUILD_ARGUMENTS = (
    '-p', 'tdnsd', '--features', 'dnscrypt', '--test', 'dnscrypt_resources',
    '--no-run', '--message-format=json',
)
RUN_ARGUMENTS = (
    '-p', 'tdnsd', '--features', 'dnscrypt', '--test', 'dnscrypt_resources',
    TEST_NAME, '--', '--exact', '--nocapture',
)
COMPILE_COMMAND = ('python3', '-B', 'tools/run_workspace_tests.py', '--', *BUILD_ARGUMENTS)
RUN_COMMAND = ('python3', '-B', 'tools/run_workspace_tests.py', '--', *RUN_ARGUMENTS)
CLEAN_COMMAND = (
    'cargo', '+1.99.1', 'clean', '--package', 'tdnsd', '--profile', 'test',
    '--target-dir', '<isolated-target-dir>',
)
NAMESPACE_WRAPPER = (
    'ip link set lo up\nexec python3 -B tools/run_workspace_tests.py -- '
    + ' '.join(RUN_ARGUMENTS)
)
NAMESPACE_COMMAND = (
    'unshare', '--user', '--map-root-user', '--net', '--', 'sh', '-ec', NAMESPACE_WRAPPER,
)
BUILD_SCHEMA = 3
MANIFEST_SCHEMA = 3
BUILD_FIELDS_V2 = frozenset((
    'schema', 'source_commit', 'runtime_source', 'test_sources_sha256',
    'capture_inputs_sha256', 'toolchain', 'rustc', 'host', 'features', 'profile',
    'locked', 'offline', 'daemon_sha256', 'observer_sha256', 'artifacts',
    'physical_daemon_compilation', 'physical_observer_compilation',
    'compiler_log_sha256', 'clean_log_sha256', 'clean_command', 'compile_command',
    'run_command', 'namespace_command', 'environment',
))
BUILD_FIELDS_V3 = BUILD_FIELDS_V2 | frozenset(('observer_source_sha256',))
MANIFEST_FIELDS_V2 = frozenset((
    'schema', 'case', 'files', 'controller_sha256', 'namespace_wrapper_sha256',
    'raw_log_sha256', 'summary', 'original_counterparts', 'review_status',
))
MANIFEST_SHAS = frozenset({
    '93c42895e321390251f6f6551e4725bea6680e34e437dd3c462fc73a4565fbd9',
    '2f65edfea120ee35a24fed7c7d640f169f4df0a6e05969ccb8a97acc657ebb0f',
    '89cf5482b5eff6fffa15462f3be2c74a214d8efa6590b5a98c289bfa1a0f5de2',
    'b45443d04203883473a1878953663b5607c50c4dd7881d7be46b1b5f347a10b9',
    '0dc4fd164821e770b84f04e29c8fb66dcd9769b163fb37a9f1ba5d7d89d71e58',
    '5b51b9282d28808086e2585eaba60bd26044f5ea32b25ee96fa128fd9e21b3d2',
    'bb8e9317390facbf7f5c64b6a8c70c778485c52d3e0a7ec5694b7083527a9845',
    '10f556edd6e70b36f841e12aae6528571ed0490c0339ee5b21565f02f0aad0f9',
    '6b527c51990c30bef79ad3607f39d5742b35d474e53807a306c6fcf806696c62',
    'c7a1a8d2b9a72b7b31fc84934a4d848f08e547bf4feb858a4b1dd4a8003f8f19',
    'd639bdae197405fdb20c4e1e0d9bb36692a4d3d3af1684d390f1fe6196806fa7',
    'dd84fe99ff436443f333716977ea2464987c37ff314723006e37e38ecf637a19',
    'bb32085e10961a44d800042821ba8944bab32beec3059cdaf7b9902bfb5a620f',
    '963697ad03975d463531b89710dd91a0f160058d17160126a66c2a3962c8ee7e',
    'f58e777e765f6b342533d72df2d788f357915ea6f4bd5b935034b9cda5973519',
    '4ad9b219c44223f8b331319540ab6dfeaa2b91985af7a75c65a0a7291e22eb6a',
    'efe4024bf97ef4bf7df8d3a226f58a70092a8bd9bd2525b03a3897b116be4320',
    '08ccc69d770b2788af9cd1fe477595a53f0441377640b154415711497f6d8d9e',
    '19b8a7870b506fb3b6f1e556b97a8ab86b52b5caecb389b94ce7dac19b99260f',
})
PHASES = (
    ('initial', 0, 1, 0, 0),
    ('held_before_rotation', 1, 1, 1, 1),
    ('rotated_while_reply_held', 1, 2, 0, 1),
    ('old_reply_completed', 0, 1, 0, 1),
    ('held_after_rotation', 1, 1, 1, 2),
    ('new_reply_completed', 0, 1, 1, 2),
    ('shutdown', 0, 0, 0, 0),
)
FIELDS = frozenset((
    'version', 'active_replies', 'certificate_entries', 'certificate_entry_payload_bytes',
    'shared_key_entries', 'shared_key_capacity', 'shared_key_payload_bytes',
    'replay_nonce_entries', 'replay_nonce_capacity', 'replay_nonce_payload_bytes',
    'dnscrypt_socket_owners',
))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def hash_value(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def positive_integer(value):
    return type(value) is int and value > 0


def verify_observation(record):
    require(type(record) is dict and set(record) == {
        'schema', 'case', 'daemon_pid', 'observer_pid', 'network_namespace', 'pointer_bytes',
        'daemon_sha256', 'observer_sha256', 'peer_requests', 'client_replies',
        'listeners_rebound_after_shutdown', 'samples'}, 'DNSCrypt observation fields differ')
    require(type(record['schema']) is int and record['schema'] == 1 and record['case'] == CASE,
            'DNSCrypt observation identity differs')
    require(all(positive_integer(record[key]) for key in ('daemon_pid', 'observer_pid'))
            and record['daemon_pid'] != record['observer_pid'], 'DNSCrypt process identity differs')
    require(type(record['network_namespace']) is str
            and re.fullmatch(r'net:\[[0-9]+\]', record['network_namespace']),
            'DNSCrypt network namespace missing')
    require(all(hash_value(record[key]) for key in ('daemon_sha256', 'observer_sha256')),
            'DNSCrypt executable identity missing')
    require(type(record['pointer_bytes']) is int and record['pointer_bytes'] in (4, 8),
            'DNSCrypt pointer width differs')
    require(all(type(record[key]) is int and record[key] == 2
                for key in ('peer_requests', 'client_replies'))
            and record['listeners_rebound_after_shutdown'] is True,
            'DNSCrypt wire or listener release observation differs')
    samples = record['samples']
    require(type(samples) is list and len(samples) == len(PHASES), 'DNSCrypt lifecycle is incomplete')
    for row, (phase, active, certs, keys, nonces) in zip(samples, PHASES):
        require(type(row) is dict and set(row) == ({'phase', 'dnscrypt'} if phase == 'shutdown'
                                                 else {'phase', 'dnscrypt', 'listener_sockets'})
                and row['phase'] == phase, 'DNSCrypt lifecycle order or sample fields differ')
        fields = row['dnscrypt']
        require(type(fields) is dict and set(fields) == FIELDS
                and all(type(value) is int and value >= 0 for value in fields.values()),
                'DNSCrypt ownership measurement missing, unavailable or nonnumeric')
        expected = dict(version=2, active_replies=active, certificate_entries=certs,
                        shared_key_entries=keys, replay_nonce_entries=nonces,
                        shared_key_capacity=512, replay_nonce_capacity=8192, dnscrypt_socket_owners=0)
        require(all(fields[key] == value for key, value in expected.items()),
                f'DNSCrypt owner counts differ: {phase}')
        # Seen contains a 66-byte peer and a 12-byte nonce, in both set and FIFO.
        require(fields['replay_nonce_payload_bytes'] == nonces * 2 * (32 + 32 + 2 + 12),
                f'DNSCrypt replay payload differs: {phase}')
        if phase != 'shutdown':
            require(type(row['listener_sockets']) is dict
                    and set(row['listener_sockets']) == {'tcp', 'udp'}
                    and all(type(value) is int and value == 1 for value in row['listener_sockets'].values()),
                    f'DNSCrypt listener socket attribution differs: {phase}')
    certificate_bytes = samples[0]['dnscrypt']['certificate_entry_payload_bytes']
    require(certificate_bytes > 0 and all(
        row['dnscrypt']['certificate_entry_payload_bytes'] == certificate_bytes * certs
        for row, (_, _, certs, _, _) in zip(samples, PHASES)), 'DNSCrypt certificate payload lifetime differs')
    cached = samples[1]['dnscrypt']['shared_key_payload_bytes']
    retained = samples[2]['dnscrypt']['shared_key_payload_bytes']
    # Cache indexing owns two Peer values plus one Arc handle per cached key.
    require(retained > 0 and cached - retained == 2 * (32 + 32 + 2) + record['pointer_bytes'],
            'DNSCrypt evicted reply payload or cache-index accounting differs')
    require([row['dnscrypt']['shared_key_payload_bytes'] for row in samples]
            == [0, cached, retained, 0, cached, cached, 0], 'DNSCrypt shared-key payload lifetime differs')
    return record


def verify_pair(records):
    require(type(records) is list and len(records) == 2, 'DNSCrypt requires two observations')
    for record in records:
        verify_observation(record)
    require(len({record[key] for record in records for key in ('daemon_pid', 'observer_pid')}) == 4,
            'DNSCrypt process identity reused')
    require(records[0]['network_namespace'] != records[1]['network_namespace'],
            'DNSCrypt isolated namespace reused')
    identities = {'daemon_pid', 'observer_pid', 'network_namespace'}
    require({key: value for key, value in records[0].items() if key not in identities}
            == {key: value for key, value in records[1].items() if key not in identities},
            'DNSCrypt independent observations differ')
    return dict(daemon_processes=2, lifecycle_samples=14, peer_requests=4, client_replies=4,
                listener_socket_observations=24, original_counterparts='not measured',
                independent_review='pending')


def verify_capture_sources(committed_inputs, current_inputs):
    """Reject any captured source that changed between checkout and execution."""
    require(type(committed_inputs) is dict and type(current_inputs) is dict
            and current_inputs == committed_inputs,
            'DNSCrypt capture inputs changed during capture')
    return True


def verify_capture_metadata(manifest, build, *, committed_inputs, current_inputs=None):
    """Check the controller, helper, wrapper and fixed command provenance."""
    require(type(manifest) is dict and type(manifest.get('schema')) is int
            and manifest['schema'] in (2, MANIFEST_SCHEMA),
            'DNSCrypt capture manifest schema differs')
    require(type(build) is dict and type(build.get('schema')) is int
            and build['schema'] in (2, BUILD_SCHEMA),
            'DNSCrypt capture build schema differs')
    schema = build['schema']
    require(manifest['schema'] == schema, 'DNSCrypt capture manifest and build versions differ')
    require(set(manifest) == MANIFEST_FIELDS_V2,
            'DNSCrypt capture manifest fields differ')
    require(set(build) == (BUILD_FIELDS_V3 if schema == BUILD_SCHEMA else BUILD_FIELDS_V2),
            'DNSCrypt capture build fields differ')
    require(type(manifest.get('controller_sha256')) is str
            and hash_value(manifest['controller_sha256']), 'DNSCrypt controller digest is malformed')
    require(type(manifest.get('namespace_wrapper_sha256')) is str
            and hash_value(manifest['namespace_wrapper_sha256']),
            'DNSCrypt namespace-wrapper digest is malformed')
    logs = manifest.get('raw_log_sha256')
    expected_log_names = {'a', 'b', 'clean', 'compile'} if schema == BUILD_SCHEMA else {'a', 'b'}
    require(type(logs) is dict and set(logs) == expected_log_names
            and all(hash_value(value) for value in logs.values()),
            'DNSCrypt raw-log digests are malformed')
    if schema == BUILD_SCHEMA:
        require(logs['clean'] == build.get('clean_log_sha256')
                and logs['compile'] == build.get('compiler_log_sha256'),
                'DNSCrypt clean and compiler log digests differ from the build receipt')
    require(build.get('capture_inputs_sha256') == committed_inputs,
            'DNSCrypt controller or helper inputs differ from their capture commit')
    if schema == BUILD_SCHEMA:
        require(build.get('observer_source_sha256') == {
            path: committed_inputs[path] for path in SOURCES
        }, 'DNSCrypt observer source was not bound to the committed compile input')
    require(manifest['controller_sha256'] == committed_inputs[CAPTURE_CONTROLLER],
            'DNSCrypt controller digest differs from the committed capture input')
    require(manifest['namespace_wrapper_sha256'] == sha(NAMESPACE_WRAPPER.encode()),
            'DNSCrypt namespace wrapper differs from the reviewed command')
    require(build.get('clean_command') == list(CLEAN_COMMAND)
            and build.get('compile_command') == list(COMPILE_COMMAND)
            and build.get('run_command') == list(RUN_COMMAND)
            and build.get('namespace_command') == list(NAMESPACE_COMMAND),
            'DNSCrypt compile or execution command differs')
    require(type(build.get('artifacts')) is dict
            and set(build['artifacts']) == {'daemon', 'observer'},
            'DNSCrypt physical artifact records differ')
    require(build.get('physical_daemon_compilation') is True
            and build.get('physical_observer_compilation') is True,
            'DNSCrypt physical compilation flags differ')
    daemon, observer = build['artifacts']['daemon'], build['artifacts']['observer']
    require(daemon == {
        'target': 'tdnsd', 'kind': ['bin'], 'fresh': False,
        'sha256': build.get('daemon_sha256'),
    }, 'DNSCrypt daemon was not freshly compiled or its artifact digest differs')
    require(observer == {
        'target': 'dnscrypt_resources', 'kind': ['test'], 'fresh': False,
        'sha256': build.get('observer_sha256'),
    }, 'DNSCrypt observer was not freshly compiled or its artifact digest differs')
    rustc = build.get('rustc')
    require(type(rustc) is str and rustc.startswith('rustc 1.99.1 ')
            and any(line == 'release: 1.99.1' for line in rustc.splitlines())
            and any(line.startswith('host: ') for line in rustc.splitlines()),
            'DNSCrypt compiler version or host is missing')
    host = next(line.removeprefix('host: ') for line in rustc.splitlines()
                if line.startswith('host: '))
    require(build.get('host') == host == 'x86_64-unknown-linux-gnu',
            'DNSCrypt build host differs')
    require(build.get('environment') == {
        'TMPDIR': '/var/tmp',
        'CARGO_PROFILE_DEV_DEBUG': '0',
        'CARGO_PROFILE_TEST_DEBUG': '0',
        'CARGO_INCREMENTAL': '0',
        'CARGO_BUILD_JOBS': '1',
    }, 'DNSCrypt build environment differs')
    if current_inputs is not None:
        current_capture_inputs = {
            path: digest for path, digest in current_inputs.items()
            if path not in REVALIDATABLE_CAPTURE_INPUTS
        }
        committed_capture_inputs = {
            path: digest for path, digest in committed_inputs.items()
            if path not in REVALIDATABLE_CAPTURE_INPUTS
        }
        require(current_capture_inputs == committed_capture_inputs,
                'DNSCrypt current capture controller or helper differs from the recorded build')
    return True


def verify(folder=FOLDER, *, require_current=True, candidate=False):
    require(type(candidate) is bool, 'DNSCrypt candidate mode must be boolean')
    require(not candidate or require_current,
            'DNSCrypt candidate mode requires current-source qualification')
    raw = (folder / 'manifest.json').read_bytes()
    if not candidate:
        require(sha(raw) in MANIFEST_SHAS, 'DNSCrypt frozen manifest differs')
    manifest = json.loads(raw)
    require(type(manifest) is dict, 'DNSCrypt manifest identity differs')
    require(not candidate or manifest.get('schema') == MANIFEST_SCHEMA,
            'fresh DNSCrypt candidates require schema 3')
    require(type(manifest['schema']) is int and manifest['schema'] in (1, 2, MANIFEST_SCHEMA)
            and manifest['case'] == CASE
            and set(manifest['files']) == {*REPORTS, 'build.json'}, 'DNSCrypt manifest identity differs')
    for name in manifest['files']:
        require(hash_value(manifest['files'][name]) and sha((folder / name).read_bytes()) == manifest['files'][name],
                f'DNSCrypt recorded artifact differs: {name}')
    build = json.loads((folder / 'build.json').read_bytes())
    commit = build['source_commit']
    require(type(commit) is str and re.fullmatch('[0-9a-f]{40}', commit), 'DNSCrypt source identity differs')
    qualify_runtime_source(build['runtime_source'], ROOT, commit, require_current=require_current)
    require(build['test_sources_sha256'] == source_digests(ROOT, commit, SOURCES),
            'DNSCrypt observer source identity differs')
    if require_current:
        require(build['test_sources_sha256'] == {path: sha((ROOT / path).read_bytes()) for path in SOURCES},
                'DNSCrypt current observer source differs')
    require(type(build['schema']) is int and build['schema'] == manifest['schema']
            and build['locked'] is True and build['offline'] is True
            and build['toolchain'] == '1.99.1' and build['features'] == ['dnscrypt']
            and build['profile'] == 'test-unoptimized-debug0-incremental0'
            and all(hash_value(build[key]) for key in ('daemon_sha256', 'observer_sha256', 'compiler_log_sha256')),
            'DNSCrypt build identity differs')
    if manifest['schema'] in (2, MANIFEST_SCHEMA):
        capture_inputs = CAPTURE_INPUTS if manifest['schema'] == MANIFEST_SCHEMA else LEGACY_CAPTURE_INPUTS
        committed_inputs = source_digests(ROOT, commit, capture_inputs)
        current_inputs = ({path: sha((ROOT / path).read_bytes()) for path in capture_inputs}
                          if require_current else None)
        verify_capture_metadata(manifest, build, committed_inputs=committed_inputs,
                                current_inputs=current_inputs)
    else:
        require(not require_current, 'legacy DNSCrypt capture cannot establish current provenance')
    records = [json.loads((folder / name).read_bytes()) for name in REPORTS]
    require(all(record[key] == build[key] for record in records
                for key in ('daemon_sha256', 'observer_sha256')), 'DNSCrypt captured image differs from build')
    summary = verify_pair(records)
    require(manifest['summary'] == summary and manifest['original_counterparts'] == 'not measured'
            and manifest['review_status'].startswith('pending independent review;'),
            'DNSCrypt recorded scope or summary differs')
    return summary


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--folder', type=Path, default=FOLDER)
    parser.add_argument('--archive', action='store_true', help='Validate recorded scope without current-runtime credit')
    parser.add_argument('--candidate', action='store_true',
                        help='Validate a fresh current-source capture before its manifest is pinned')
    args = parser.parse_args()
    if args.candidate and args.archive:
        parser.error('--candidate cannot be combined with --archive')
    print(json.dumps(verify(args.folder, require_current=not args.archive,
                            candidate=args.candidate), indent=2))
