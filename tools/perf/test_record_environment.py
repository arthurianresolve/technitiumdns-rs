"""Privacy and failure controls for performance environment records."""

import hashlib
from contextlib import redirect_stderr
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import record_environment as recorder


class EnvironmentRecordTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / 'Cargo.lock').write_text('synthetic lock')
        self.artifact = self.root / 'daemon'
        self.artifact.write_bytes(b'synthetic executable')

    def test_artifact_digest_and_external_path_redaction(self):
        record = recorder.artifact_identity('daemon', self.artifact, self.root)
        self.assertEqual(record['repository_path'], 'daemon')
        self.assertEqual(record['size_bytes'], len(b'synthetic executable'))
        self.assertEqual(record['sha256'], hashlib.sha256(b'synthetic executable').hexdigest())

        external_temp = tempfile.TemporaryDirectory()
        self.addCleanup(external_temp.cleanup)
        external_root = Path(external_temp.name)
        external_artifact = external_root / 'daemon'
        external_artifact.write_bytes(b'external executable')
        external = recorder.artifact_identity('daemon', external_artifact, self.root)
        self.assertIsNone(external['repository_path'])
        self.assertNotIn(str(external_root), json.dumps(external))

    def test_artifact_labels_and_missing_files_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'invalid artifact label'):
            recorder.artifact_identity('../daemon', self.artifact, self.root)
        with self.assertRaisesRegex(ValueError, 'not a file'):
            recorder.artifact_identity('daemon', self.root / 'missing', self.root)

    def test_dirty_identity_hashes_paths_without_listing_them(self):
        self.git('init', '-q')
        self.git('config', 'user.email', 'synthetic@example.invalid')
        self.git('config', 'user.name', 'Synthetic test')
        tracked = self.root / 'tracked.txt'
        tracked.write_text('before')
        self.git('add', 'Cargo.lock', 'daemon', 'tracked.txt')
        self.git('commit', '-qm', 'synthetic baseline')
        tracked.write_text('after')
        identity = recorder.dirty_identity(self.root)
        self.assertFalse(identity['clean'])
        self.assertEqual(identity['path_count'], 1)
        self.assertNotIn('tracked.txt', json.dumps(identity))

    def test_collect_binds_tools_lock_artifacts_and_environment(self):
        values = {
            ('git', 'rev-parse', '--verify', 'HEAD^{commit}'): '1' * 40,
            ('git', 'branch', '--show-current'): 'synthetic',
            ('git', 'rev-parse', 'HEAD:crates'): '2' * 40,
            ('git', 'rev-parse', 'HEAD:vendor'): '3' * 40,
            ('rustc', '+1.99.1', '-vV'): 'rustc 1.99.1 synthetic',
            ('cargo', '+1.99.1', '--version'): 'cargo 1.99.1 synthetic',
        }

        def fake_run(*args, cwd):
            self.assertEqual(cwd, self.root)
            return values[args]

        with patch.object(recorder, 'run', side_effect=fake_run), \
             patch.object(recorder, 'dirty_identity', return_value={
                 'clean': True, 'path_count': 0, 'path_list_sha256': hashlib.sha256(b'').hexdigest(),
             }), \
             patch.object(recorder, 'cpu_model', return_value='Synthetic CPU'), \
             patch.object(recorder, 'cpu_policies', return_value=[]), \
             patch.object(recorder, 'cgroup_limits', return_value={}):
            record = recorder.collect(
                [('daemon', self.artifact)], root=self.root,
                scope='shared-host-loopback-diagnostic', profile='release',
                build_commands=['cargo +1.99.1 build --release --locked'],
                rustflags='-C opt-level=3',
            )

        self.assertEqual(record['source']['commit'], '1' * 40)
        self.assertEqual(record['build']['cargo_lock_sha256'],
                         hashlib.sha256(b'synthetic lock').hexdigest())
        self.assertEqual(record['build']['commands'], ['cargo +1.99.1 build --release --locked'])
        self.assertEqual(record['build']['artifacts']['daemon']['sha256'],
                         hashlib.sha256(b'synthetic executable').hexdigest())
        identity = record.pop('environment_id')
        canonical = json.dumps(record, sort_keys=True, separators=(',', ':')).encode()
        self.assertEqual(identity, hashlib.sha256(canonical).hexdigest())
        self.assertNotIn(str(self.root), json.dumps(record))

    def test_build_commands_reject_newlines(self):
        with self.assertRaisesRegex(ValueError, 'single-line'):
            recorder.collect([], root=self.root, scope='shared-host-loopback-diagnostic',
                             profile='release', build_commands=['cargo build\nsecret'])

    def test_existing_output_is_preserved(self):
        output = self.root / 'record.json'
        output.write_bytes(b'keep this record')
        argv = ['record_environment.py', '--artifact', f'daemon={self.artifact}',
                '--output', str(output), '--scope', 'shared-host-loopback-diagnostic',
                '--profile', 'release', '--build-command', 'cargo build']
        error = StringIO()
        with patch.object(sys, 'argv', argv), redirect_stderr(error), \
             self.assertRaises(SystemExit) as raised:
            recorder.main()
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(output.read_bytes(), b'keep this record')
        self.assertNotIn(str(output), error.getvalue())

    def test_output_creation_does_not_replace_a_concurrent_writer(self):
        output = self.root / 'record.json'
        argv = ['record_environment.py', '--artifact', f'daemon={self.artifact}',
                '--output', str(output), '--scope', 'shared-host-loopback-diagnostic',
                '--profile', 'release', '--build-command', 'cargo build']

        def race(*args, **kwargs):
            output.write_bytes(b'concurrent record')
            return {'environment_id': 'synthetic'}

        with patch.object(sys, 'argv', argv), patch.object(recorder, 'collect', side_effect=race), \
             self.assertRaises(SystemExit) as raised:
            recorder.main()
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(output.read_bytes(), b'concurrent record')

    def git(self, *args):
        subprocess.run(['git', *args], cwd=self.root, check=True, capture_output=True, text=True)


if __name__ == '__main__':
    unittest.main()
