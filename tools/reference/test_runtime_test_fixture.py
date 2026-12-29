"""Historical collectors must not change subsequent candidate checks."""

from importlib import import_module
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import runtime_test_fixture as fixture


class FixtureIsolationTests(unittest.TestCase):
    def test_collector_imports_are_scoped_even_on_failure(self):
        original = sys.path.copy()
        name = '_synthetic_runtime_fixture_checker'
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder / (name + '.py')).write_text('revision = "archive"\n')
            with patch.object(fixture, 'checkout', return_value=folder):
                with self.assertRaisesRegex(ValueError, 'rejected'):
                    with fixture.recorded_runtime('archive'):
                        sys.path.insert(0, work)
                        self.assertEqual(import_module(name).revision, 'archive')
                        raise ValueError('rejected')
            self.assertEqual(sys.path, original)
            self.assertNotIn(name, sys.modules)
