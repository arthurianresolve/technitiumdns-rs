"""A frozen mutation-test root must not replace current coverage qualification."""

import json
import subprocess
import unittest
from unittest.mock import patch

from archived_s03_fixture import COMMIT, LIVE_ROOT, archived_root
import runtime_source
from runtime_source import objects
from verify_current_transport import validate_map


class ArchivedS03FixtureTests(unittest.TestCase):
    def test_fixture_omits_unrelated_captures_without_changing_the_git_snapshot(self):
        root = archived_root()
        reference = 'evidence/s05/resolver-doq-views-reference.json'
        self.assertEqual(list((root / 'evidence/s05').iterdir()), [root / reference])
        self.assertEqual((root / reference).read_bytes(), subprocess.check_output(
            ['git', 'show', f'{COMMIT}:{reference}'], cwd=LIVE_ROOT))
        self.assertEqual(subprocess.check_output(['git', 'rev-parse', 'HEAD:evidence/s05'], cwd=root),
                         subprocess.check_output(['git', 'rev-parse', f'{COMMIT}:evidence/s05'], cwd=LIVE_ROOT))

    def test_fixture_has_the_exact_recorded_source_and_separate_head(self):
        root = archived_root()
        actual = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
        self.assertEqual(actual, COMMIT)
        self.assertNotEqual(root, LIVE_ROOT)
        base = json.loads((root / 'evidence/s03/current/map.json').read_bytes())
        self.assertEqual(objects(root, base['commit']), objects(root, 'HEAD'))
        validate_map(root, base)

    def test_archive_root_does_not_authorize_current_coverage(self):
        root = archived_root()
        base = json.loads((root / 'evidence/s03/current/map.json').read_bytes())
        actual = runtime_source.runtime_objects

        def changed(repository, commit):
            snapshot = actual(repository, commit)
            return {**snapshot, 'crates': '0'*40} if commit == 'HEAD' else snapshot

        with patch.object(runtime_source, 'runtime_objects', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'S03 release sources or lockfile changed|runtime source differs from current committed source'):
                validate_map(LIVE_ROOT, base)

    def test_source_is_read_from_the_pinned_checkout(self):
        path = 'crates/tdns-transport/src/egress.rs'
        content = subprocess.check_output(['git', 'show', f'{COMMIT}:{path}'], cwd=LIVE_ROOT)
        self.assertEqual((archived_root() / path).read_bytes(), content)
        self.assertFalse((archived_root() / path).is_symlink())


if __name__ == '__main__':
    unittest.main()
