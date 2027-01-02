"""Reject missing ownership and synthetic changes to the DNSCrypt lifecycle."""

import copy
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import capture_dnscrypt_resources as capture
import verify_dnscrypt_resources as verifier
from verify_dnscrypt_resources import (
    BUILD_SCHEMA,
    CAPTURE_CONTROLLER,
    CAPTURE_INPUTS,
    CASE,
    MANIFEST_SCHEMA,
    NAMESPACE_WRAPPER,
    PHASES,
    verify_capture_metadata,
    verify_observation,
    verify_pair,
)


def observation():
    samples = []
    for (phase, active, certs, keys, nonces), shared in zip(PHASES, (0, 204, 64, 0, 204, 204, 0)):
        row = dict(phase=phase, dnscrypt=dict(
            version=2, active_replies=active, certificate_entries=certs,
            certificate_entry_payload_bytes=128 * certs,
            shared_key_entries=keys, shared_key_capacity=512, shared_key_payload_bytes=shared,
            replay_nonce_entries=nonces, replay_nonce_capacity=8192,
            replay_nonce_payload_bytes=156 * nonces, dnscrypt_socket_owners=0))
        if phase != 'shutdown':
            row['listener_sockets'] = dict(tcp=1, udp=1)
        samples.append(row)
    # These are invented unit-test values, not captured measurements.
    return dict(schema=1, case=CASE, daemon_pid=10, observer_pid=11,
                network_namespace='net:[1234]', pointer_bytes=8,
                daemon_sha256='1' * 64, observer_sha256='2' * 64,
                peer_requests=2, client_replies=2, listeners_rebound_after_shutdown=True,
                samples=samples)


class DNSCryptResourceTests(unittest.TestCase):
    def test_cargo_cached_artifacts_cannot_claim_physical_compilation(self):
        with TemporaryDirectory() as temporary:
            binary = Path(temporary) / 'tdnsd'
            binary.write_bytes(b'fresh synthetic executable')
            record = dict(reason='compiler-artifact', target=dict(name='tdnsd', kind=['bin']),
                          fresh=False, executable=str(binary), filenames=[str(binary)])
            log = json.dumps(record).encode() + b'\n'
            self.assertEqual(capture.compiled_artifact(
                log, target_name='tdnsd', kind=('bin',), executable_name='tdnsd'), binary)
            cached = dict(record, fresh=True)
            with self.assertRaisesRegex(ValueError, 'reused instead of freshly compiled'):
                capture.compiled_artifact(
                    json.dumps(cached).encode(), target_name='tdnsd', kind=('bin',),
                    executable_name='tdnsd')
            observer = dict(
                reason='compiler-artifact',
                target=dict(name='dnscrypt_resources', kind=['test']),
                fresh=False,
                executable=str(binary),
                filenames=[str(binary)],
            )
            self.assertEqual(capture.compiled_artifact(
                json.dumps(observer).encode(), target_name='dnscrypt_resources',
                kind=('test',), executable_name='dnscrypt_resources'), binary)

    def test_capture_log_requires_one_unambiguous_json_observation(self):
        record = dict(case=CASE, sample='synthetic')
        line = 'Q046_DNSCRYPT_OWNERSHIP ' + json.dumps(record)
        self.assertEqual(capture.record_from_log(line.encode()), record)
        for damaged in (
            line + '\n' + line,
            line + ' Q046_DNSCRYPT_OWNERSHIP ' + json.dumps(record),
            'Q046_DNSCRYPT_OWNERSHIP []',
        ):
            with self.subTest(damaged=damaged), self.assertRaises(ValueError):
                capture.record_from_log(damaged.encode())

    def test_candidate_bundle_preserves_captured_process_identity(self):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            records = [observation(), observation()]
            build = {"source_commit": "0" * 40}
            for name, record in zip(("candidate-a.json", "candidate-b.json"), records, strict=True):
                (folder / name).write_text(json.dumps(record, indent=2) + "\n")
            (folder / "build.json").write_text(json.dumps(build, indent=2) + "\n")
            manifest = {"files": {}}
            (folder / "manifest.json").write_text(json.dumps(manifest, separators=(",", ":")) + "\n")
            capture.verify_serialized_capture(folder, records, build, manifest)

            damaged = (json.dumps(records[0], indent=2) + "\n").replace(
                '"daemon_pid": 10,', '"daemon_pid": 10, "daemon_pid": 10,', 1)
            (folder / "candidate-a.json").write_text(damaged)
            with self.assertRaisesRegex(ValueError, "serialized DNSCrypt observations"):
                capture.verify_serialized_capture(folder, records, build, manifest)

    def test_candidate_mode_rejects_legacy_capture_schema(self):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            (folder / 'manifest.json').write_text(json.dumps({'schema': 2}))
            with self.assertRaisesRegex(ValueError, 'fresh DNSCrypt candidates require schema 3'):
                verifier.verify(folder, candidate=True)

    def test_capture_metadata_binds_controller_runner_wrapper_and_commands(self):
        inputs = {path: str(index + 1) * 64 for index, path in enumerate(CAPTURE_INPUTS)}
        daemon_hash, observer_hash = 'a' * 64, 'b' * 64
        build = dict(
            schema=BUILD_SCHEMA,
            source_commit='0' * 40,
            runtime_source={'schema': 3, 'objects': {}},
            test_sources_sha256={verifier.SOURCES[0]: 'c' * 64},
            observer_source_sha256={verifier.SOURCES[0]: inputs[verifier.SOURCES[0]]},
            capture_inputs_sha256=inputs,
            toolchain='1.99.1',
            features=['dnscrypt'],
            profile='test-unoptimized-debug0-incremental0',
            locked=True,
            offline=True,
            host='x86_64-unknown-linux-gnu',
            clean_command=list(verifier.CLEAN_COMMAND),
            compile_command=list(verifier.COMPILE_COMMAND),
            run_command=list(verifier.RUN_COMMAND),
            namespace_command=list(verifier.NAMESPACE_COMMAND),
            artifacts={
                'daemon': dict(target='tdnsd', kind=['bin'], fresh=False, sha256=daemon_hash),
                'observer': dict(target='dnscrypt_resources', kind=['test'], fresh=False,
                                 sha256=observer_hash),
            },
            physical_daemon_compilation=True,
            physical_observer_compilation=True,
            daemon_sha256=daemon_hash,
            observer_sha256=observer_hash,
            compiler_log_sha256='e' * 64,
            clean_log_sha256='f' * 64,
            environment={
                'TMPDIR': '/var/tmp', 'CARGO_PROFILE_DEV_DEBUG': '0',
                'CARGO_PROFILE_TEST_DEBUG': '0', 'CARGO_INCREMENTAL': '0',
                'CARGO_BUILD_JOBS': '1',
            },
            rustc='rustc 1.99.1 (synthetic)\nrelease: 1.99.1\nhost: x86_64-unknown-linux-gnu\n',
        )
        manifest = dict(schema=MANIFEST_SCHEMA, case=CASE,
                        files={'candidate-a.json': '1' * 64, 'candidate-b.json': '2' * 64,
                               'build.json': '3' * 64},
                        controller_sha256=inputs[CAPTURE_CONTROLLER],
                        namespace_wrapper_sha256=verifier.sha(NAMESPACE_WRAPPER.encode()),
                        raw_log_sha256={'a': 'c' * 64, 'b': 'd' * 64,
                                        'clean': 'f' * 64, 'compile': 'e' * 64}, summary={},
                        original_counterparts='not measured', review_status='pending independent review')
        self.assertTrue(verify_capture_metadata(
            manifest, build, committed_inputs=inputs, current_inputs=inputs))
        replay_policy_change = dict(
            inputs, **{'tools/reference/runtime_source.py': 'f' * 64})
        self.assertTrue(verify_capture_metadata(
            manifest, build, committed_inputs=inputs,
            current_inputs=replay_policy_change))
        changed_capture_helper = dict(
            inputs, **{'tools/run_workspace_tests.py': '0' * 64})
        with self.assertRaisesRegex(ValueError, 'current capture controller or helper'):
            verify_capture_metadata(
                manifest, build, committed_inputs=inputs,
                current_inputs=changed_capture_helper)

        changed_helper = dict(inputs, **{'tools/run_workspace_tests.py': 'e' * 64})
        with self.assertRaisesRegex(ValueError, 'controller or helper inputs'):
            verify_capture_metadata(manifest, build, committed_inputs=changed_helper)
        changed_observer = dict(build, observer_source_sha256={verifier.SOURCES[0]: '0' * 64})
        with self.assertRaisesRegex(ValueError, 'observer source was not bound'):
            verify_capture_metadata(manifest, changed_observer, committed_inputs=inputs)
        manifest['namespace_wrapper_sha256'] = 'f' * 64
        with self.assertRaisesRegex(ValueError, 'namespace wrapper'):
            verify_capture_metadata(manifest, build, committed_inputs=inputs)

    def test_capture_metadata_rejects_malformed_raw_log_digests_and_commands(self):
        inputs = {path: str(index + 1) * 64 for index, path in enumerate(CAPTURE_INPUTS)}
        daemon_hash, observer_hash = 'a' * 64, 'b' * 64
        build = dict(
            schema=BUILD_SCHEMA,
            source_commit='0' * 40,
            runtime_source={'schema': 3, 'objects': {}},
            test_sources_sha256={verifier.SOURCES[0]: 'c' * 64},
            observer_source_sha256={verifier.SOURCES[0]: inputs[verifier.SOURCES[0]]},
            capture_inputs_sha256=inputs,
            toolchain='1.99.1',
            features=['dnscrypt'],
            profile='test-unoptimized-debug0-incremental0',
            locked=True,
            offline=True,
            host='x86_64-unknown-linux-gnu',
            clean_command=list(verifier.CLEAN_COMMAND),
            compile_command=list(verifier.COMPILE_COMMAND),
            run_command=list(verifier.RUN_COMMAND),
            namespace_command=list(verifier.NAMESPACE_COMMAND),
            artifacts={
                'daemon': dict(target='tdnsd', kind=['bin'], fresh=False, sha256=daemon_hash),
                'observer': dict(target='dnscrypt_resources', kind=['test'], fresh=False,
                                 sha256=observer_hash),
            },
            physical_daemon_compilation=True,
            physical_observer_compilation=True,
            daemon_sha256=daemon_hash,
            observer_sha256=observer_hash,
            compiler_log_sha256='e' * 64,
            clean_log_sha256='f' * 64,
            environment={
                'TMPDIR': '/var/tmp', 'CARGO_PROFILE_DEV_DEBUG': '0',
                'CARGO_PROFILE_TEST_DEBUG': '0', 'CARGO_INCREMENTAL': '0',
                'CARGO_BUILD_JOBS': '1',
            },
            rustc='rustc 1.99.1 (synthetic)\nrelease: 1.99.1\nhost: x86_64-unknown-linux-gnu\n',
        )
        manifest = dict(schema=MANIFEST_SCHEMA, case=CASE,
                        files={'candidate-a.json': '1' * 64, 'candidate-b.json': '2' * 64,
                               'build.json': '3' * 64},
                        controller_sha256=inputs[CAPTURE_CONTROLLER],
                        namespace_wrapper_sha256=verifier.sha(NAMESPACE_WRAPPER.encode()),
                        raw_log_sha256={'a': 'c' * 64, 'b': 'd' * 64,
                                        'clean': 'f' * 64, 'compile': 'e' * 64}, summary={},
                        original_counterparts='not measured', review_status='pending independent review')
        for field, value, message in (
            ('raw_log_sha256', {'a': 'c' * 64}, 'raw-log digests'),
            ('raw_log_sha256', {'a': 'c' * 64, 'b': 'bad'}, 'raw-log digests'),
        ):
            damaged = dict(manifest, **{field: value})
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, message):
                verify_capture_metadata(damaged, build, committed_inputs=inputs)
        for log_name, replacement in (('clean', '0' * 64), ('compile', '9' * 64)):
            raw_logs = dict(manifest['raw_log_sha256'], **{log_name: replacement})
            damaged = dict(manifest, raw_log_sha256=raw_logs)
            with self.subTest(log_name=log_name), self.assertRaisesRegex(
                    ValueError, 'log digests differ from the build receipt'):
                verify_capture_metadata(damaged, build, committed_inputs=inputs)
        for field in ('clean_log_sha256', 'compiler_log_sha256'):
            damaged_build = dict(build, **{field: '0' * 64})
            with self.subTest(field=field), self.assertRaisesRegex(
                    ValueError, 'log digests differ from the build receipt'):
                verify_capture_metadata(manifest, damaged_build, committed_inputs=inputs)
        damaged_build = dict(build, run_command=['python3', 'wrong'])
        with self.assertRaisesRegex(ValueError, 'compile or execution command'):
            verify_capture_metadata(manifest, damaged_build, committed_inputs=inputs)

    def test_capture_rejects_observer_or_helper_edits_during_build_and_run(self):
        inputs = {path: str(index + 1) * 64 for index, path in enumerate(CAPTURE_INPUTS)}
        changed = dict(inputs, **{verifier.SOURCES[0]: '0' * 64})
        with self.assertRaisesRegex(ValueError, 'inputs changed during capture'):
            capture.verify_capture_sources(inputs, changed)
        self.assertTrue(capture.verify_capture_sources(inputs, dict(inputs)))

    def test_synthetic_independent_pair(self):
        first = observation()
        second = dict(copy.deepcopy(first), daemon_pid=12, observer_pid=13, network_namespace='net:[1235]')
        self.assertEqual(verify_pair([first, second])['lifecycle_samples'], 14)

    def test_unavailable_or_missing_payload_never_means_zero(self):
        for field in ('certificate_entry_payload_bytes', 'shared_key_payload_bytes', 'replay_nonce_payload_bytes'):
            for value in (None, 'unavailable', False, -1):
                record = observation()
                record['samples'][1]['dnscrypt'][field] = value
                with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, 'missing, unavailable or nonnumeric'):
                    verify_observation(record)
            record = observation()
            del record['samples'][1]['dnscrypt'][field]
            with self.subTest(field=field, missing=True), self.assertRaisesRegex(ValueError, 'missing, unavailable or nonnumeric'):
                verify_observation(record)

    def test_held_reply_must_retain_evicted_cipher_payload(self):
        record = observation()
        record['samples'][2]['dnscrypt']['shared_key_payload_bytes'] = 0
        with self.assertRaisesRegex(ValueError, 'evicted reply payload'):
            verify_observation(record)

    def test_cached_index_payload_must_be_accounted_separately(self):
        record = observation()
        record['samples'][2]['dnscrypt']['shared_key_payload_bytes'] += 1
        with self.assertRaisesRegex(ValueError, 'cache-index accounting'):
            verify_observation(record)

    def test_certificate_and_nonce_residency_follow_lifetime(self):
        for index, field in ((2, 'certificate_entry_payload_bytes'), (4, 'replay_nonce_payload_bytes')):
            record = observation()
            record['samples'][index]['dnscrypt'][field] += 1
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'payload'):
                verify_observation(record)

    def test_component_zero_does_not_replace_listener_socket_attribution(self):
        for change in (None, dict(tcp=0, udp=1), dict(tcp=True, udp=1), dict(tcp=1)):
            record = observation()
            record['samples'][0]['listener_sockets'] = change
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'socket attribution'):
                verify_observation(record)

    def test_reply_completion_and_shutdown_cannot_retain_payload(self):
        for index in (3, 6):
            record = observation()
            record['samples'][index]['dnscrypt']['shared_key_payload_bytes'] = 64
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, 'payload lifetime'):
                verify_observation(record)

    def test_lifecycle_cannot_be_truncated_or_reordered(self):
        record = observation()
        record['samples'].pop()
        with self.assertRaisesRegex(ValueError, 'lifecycle is incomplete'):
            verify_observation(record)
        record = observation()
        record['samples'].reverse()
        with self.assertRaisesRegex(ValueError, 'lifecycle order'):
            verify_observation(record)

    def test_process_or_namespace_reuse_is_rejected(self):
        first = observation()
        for changes, message in ((dict(network_namespace='net:[1235]'), 'process identity reused'),
                                 (dict(daemon_pid=12, observer_pid=13), 'namespace reused')):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, message):
                verify_pair([first, dict(copy.deepcopy(first), **changes)])

    def test_independent_observations_must_match(self):
        first = observation()
        second = dict(copy.deepcopy(first), daemon_pid=12, observer_pid=13, network_namespace='net:[1235]')
        second['observer_sha256'] = '3' * 64
        with self.assertRaisesRegex(ValueError, 'independent observations differ'):
            verify_pair([first, second])

    def test_peer_and_shutdown_observations_are_mandatory(self):
        for field, value in (('peer_requests', 3), ('client_replies', True), ('listeners_rebound_after_shutdown', False)):
            record = observation()
            record[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'wire or listener release'):
                verify_observation(record)

    def test_recorded_pairs_remain_verifiable_in_their_source_scope(self):
        for folder in (verifier.FOLDER, verifier.FOLDER.parent / 'dnscrypt-ownership-v2',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-26a78139',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-9849ac02',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-7a893706',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-f743a539',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-f61434e2',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-83de0832',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-ea0c373b',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-6dff0228',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-b142287c',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-eed03bdb'):
            with self.subTest(folder=folder.name):
                self.assertEqual(verifier.verify(folder, require_current=False)['daemon_processes'], 2)

    def test_latest_schema_three_pair_has_current_runtime_provenance(self):
        summary = verifier.verify(verifier.FOLDER)
        self.assertEqual(summary['daemon_processes'], 2)
        self.assertEqual(summary['lifecycle_samples'], 14)
        self.assertEqual(summary['original_counterparts'], 'not measured')

    def test_current_runtime_guard_is_not_downgraded(self):
        with patch.object(verifier, 'qualify_runtime_source', side_effect=ValueError('runtime changed')) as qualify:
            with self.assertRaisesRegex(ValueError, 'runtime changed'):
                verifier.verify()
        self.assertIs(qualify.call_args.kwargs['require_current'], True)

    def test_damaged_artifact_cannot_match_the_frozen_manifest(self):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            for name in ('manifest.json', 'build.json', *verifier.REPORTS):
                shutil.copyfile(verifier.FOLDER / name, folder / name)
            path = folder / verifier.REPORTS[0]
            path.write_bytes(path.read_bytes() + b' ')
            with self.assertRaisesRegex(ValueError, 'recorded artifact differs'):
                verifier.verify(folder)
            manifest = json.loads((folder / 'manifest.json').read_bytes())
            manifest['files'][path.name] = verifier.sha(path.read_bytes())
            (folder / 'manifest.json').write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, 'frozen manifest differs'):
                verifier.verify(folder)
            build = json.loads((folder / 'build.json').read_bytes())
            with patch.object(verifier, 'source_digests', side_effect=lambda root, commit, paths:
                              build['test_sources_sha256'] if tuple(paths) == verifier.SOURCES
                              else build['capture_inputs_sha256']), \
                    patch.object(verifier, 'verify_capture_metadata', return_value=True):
                self.assertEqual(verifier.verify(folder, candidate=True)['daemon_processes'], 2)
            with self.assertRaisesRegex(ValueError, 'requires current-source'):
                verifier.verify(folder, require_current=False, candidate=True)


if __name__ == '__main__':
    unittest.main()
