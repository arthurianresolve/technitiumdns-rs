"""Caching committed source must never cache dirty working-tree observations."""

from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import replay_native_ecs_zero_denial as denial


class DenialSourceCacheTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(denial, 'ROOT', self.root))
        self.enterContext(patch.object(denial, 'SOURCE_HELPERS', {'tools/reference/capture.py'}))
        self.paths = ('Cargo.toml', 'crates/example/src/lib.rs', 'tools/reference/capture.py')
        for name in self.paths:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('synthetic source\n')
        self.git('init', '-q')
        self.git('config', 'user.name', 'Fixture')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('add', '.')
        self.git('commit', '-qm', 'Pinned source')
        self.commit = self.git('rev-parse', 'HEAD').strip()
        self.expected = {name: denial.sha(self.root / name) for name in self.paths}
        denial._committed_digest.cache_clear()

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.root, text=True)

    def test_committed_blobs_are_read_once_but_current_bytes_are_rechecked(self):
        run = subprocess.run
        with patch.object(subprocess, 'run', wraps=run) as calls:
            denial.validate_sources(self.commit, self.expected)
            denial.validate_sources(self.commit, self.expected)
        shows = [call for call in calls.call_args_list if call.args[0][:2] == ['git', 'show']]
        self.assertEqual(len(shows), len(self.paths))
        current = self.root / 'Cargo.toml'
        original = current.read_bytes()
        current.write_bytes(original + b'changed\n')
        with self.assertRaisesRegex(ValueError, 'source digest differs: Cargo.toml'):
            denial.validate_sources(self.commit, self.expected)
        current.write_bytes(original)
        denial.validate_sources(self.commit, self.expected)

    def test_changed_expected_digest_is_not_accepted_from_the_cache(self):
        denial.validate_sources(self.commit, self.expected)
        changed = dict(self.expected, **{'Cargo.toml': '0' * 64})
        with self.assertRaisesRegex(ValueError, 'source digest differs: Cargo.toml'):
            denial.validate_sources(self.commit, changed)

    def test_missing_blob_cannot_match_a_null_expected_digest(self):
        missing = 'tools/reference/missing.py'
        with patch.object(denial, 'SOURCE_HELPERS', {'tools/reference/capture.py', missing}):
            with self.assertRaisesRegex(ValueError, 'source digest differs: tools/reference/missing.py'):
                denial.validate_sources(self.commit, dict(self.expected, **{missing: None}))

    def test_moving_reference_is_not_an_immutable_commit_identity(self):
        reference = 'g' * 40
        self.git('branch', reference)
        with self.assertRaisesRegex(ValueError, 'source identity differs'):
            denial.validate_sources(reference, self.expected)

    def test_hexadecimal_branch_name_is_not_a_commit_object_identity(self):
        reference = 'f' * 40
        self.git('branch', reference)
        with self.assertRaisesRegex(ValueError, 'source identity differs'):
            denial.validate_sources(reference, self.expected)

    def test_historical_mode_keeps_blob_guards_and_ignores_only_current_bytes(self):
        (self.root / 'Cargo.toml').write_text('changed working tree\n')
        denial.validate_sources(self.commit, self.expected, require_current=False)
        with self.assertRaisesRegex(ValueError, 'source digest differs: Cargo.toml'):
            denial.validate_sources(self.commit, dict(self.expected, **{'Cargo.toml': '0' * 64}),
                                    require_current=False)
        with self.assertRaisesRegex(ValueError, 'source digest differs: Cargo.toml'):
            denial.validate_sources(self.commit, self.expected)

    def test_new_commit_gets_its_own_blob_identity(self):
        denial.validate_sources(self.commit, self.expected)
        (self.root / 'Cargo.toml').write_text('new source\n')
        self.git('commit', '-qam', 'New source')
        current = self.git('rev-parse', 'HEAD').strip()
        expected = dict(self.expected, **{'Cargo.toml': denial.sha(self.root / 'Cargo.toml')})
        denial.validate_sources(current, expected)
        denial.validate_sources(self.commit, self.expected, require_current=False)


if __name__ == '__main__':
    unittest.main()
