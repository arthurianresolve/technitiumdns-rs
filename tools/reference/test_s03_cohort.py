"""Keep publication selection separate from source-bound capture inputs."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from s03_cohort import COHORT_FILES, CURRENT, SELECTOR, current_cohort


class CohortSelectionTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.selector = self.root / SELECTOR
        self.selector.parent.mkdir(parents=True)
        self.folder = self.root / 'evidence/s03/current-refresh-1234abcd'
        self.folder.mkdir()
        self.record = {'schema': 1, 'folder': self.folder.relative_to(self.root).as_posix()}
        self.write(self.record)
        for name in COHORT_FILES:
            (self.folder / name).touch()

    def write(self, record):
        self.selector.write_text(json.dumps(record))

    def test_committed_selection_is_complete(self):
        self.assertEqual(current_cohort(), CURRENT)

    def test_candidate_selection_does_not_change_published_selector(self):
        candidate = self.root / 'evidence/s03/current-refresh-5678efab'
        candidate.mkdir()
        for name in COHORT_FILES:
            (candidate / name).touch()
        before = self.selector.read_bytes()
        relative = candidate.relative_to(self.root).as_posix()
        with patch.dict(os.environ, {'TDNS_S03_COHORT': relative}):
            self.assertEqual(current_cohort(self.root), candidate)
        self.assertEqual(self.selector.read_bytes(), before)

    def test_candidate_selection_rejects_escaping_or_incomplete_paths(self):
        with self.assertRaisesRegex(ValueError, 'invalid S03 cohort selector'):
            current_cohort(self.root, '../outside')
        with self.assertRaisesRegex(ValueError, 'incomplete S03 cohort'):
            current_cohort(self.root, 'evidence/s03/current-refresh-5678efab')

    def test_selection_rejects_each_missing_owning_report(self):
        self.assertEqual(current_cohort(self.root), self.folder)
        for name in COHORT_FILES:
            with self.subTest(name=name):
                path = self.folder / name
                path.unlink()
                with self.assertRaisesRegex(ValueError, 'incomplete S03 cohort: '):
                    current_cohort(self.root)
                path.touch()

    def test_selection_rejects_a_directory_in_place_of_a_report(self):
        path = self.folder / 'build.json'
        path.unlink()
        path.mkdir()
        with self.assertRaisesRegex(ValueError, 'incomplete S03 cohort: build.json'):
            current_cohort(self.root)

    def test_selection_rejects_escaping_or_unsupported_paths(self):
        for folder in ('../outside', '/tmp/cohort', 'evidence/s03/../outside',
                       'evidence/s03/current-refresh-1234abcd/child', None):
            with self.subTest(folder=folder):
                self.write(dict(self.record, folder=folder))
                with self.assertRaisesRegex(ValueError, 'invalid S03 cohort selector'):
                    current_cohort(self.root)

    def test_selection_requires_the_exact_schema(self):
        for record in (None, [], {'folder': self.record['folder']}, dict(self.record, schema=True),
                       dict(self.record, schema=2), dict(self.record, extra='ignored')):
            with self.subTest(record=record):
                self.write(record)
                with self.assertRaisesRegex(ValueError, 'invalid S03 cohort selector'):
                    current_cohort(self.root)


if __name__ == '__main__':
    unittest.main()
