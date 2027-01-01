"""Historical collectors must not change subsequent candidate checks."""

from importlib import import_module
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import runtime_test_fixture as fixture


class FixtureIsolationTests(unittest.TestCase):
    def test_route_verifiers_do_not_read_live_evidence(self):
        live_evidence = fixture.ROOT / 'evidence'
        path_open = Path.open

        def guarded_open(path, *args, **kwargs):
            if path.resolve(strict=False).is_relative_to(live_evidence):
                raise AssertionError(f'route verifier read live evidence: {path}')
            return path_open(path, *args, **kwargs)

        checks = (
            ('verify_source_zero_routes', 290),
            ('verify_zero_coexistence', 128),
            ('verify_original_zero_coexistence', 64),
            ('verify_signed_zero_denial', 48),
        )
        with patch.object(Path, 'open', guarded_open):
            for name, count in checks:
                with self.subTest(checker=name):
                    checker = import_module(name)
                    self.assertEqual(fixture.verify_routes(checker.verify), count)

    def test_failed_checkout_releases_files_and_git_registration_before_retry(self):
        def partial_checkout(root, commit, profile=None):
            (root / 'unfinished').write_text(commit)
            raise OSError('checkout interrupted')

        with tempfile.TemporaryDirectory() as work, patch.object(fixture, 'ROOT', Path(work)):
            def git(*args):
                return subprocess.check_output(['git', *args], cwd=work, text=True).strip()

            git('init', '--quiet')
            git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                'commit', '--quiet', '--allow-empty', '-m', 'fixture')
            commit = git('rev-parse', 'HEAD')
            before = git('worktree', 'list', '--porcelain')
            with patch.object(fixture, '_populate', side_effect=partial_checkout):
                for _ in range(2):
                    with self.assertRaisesRegex(OSError, 'checkout interrupted'):
                        fixture.checkout(commit)
                    self.assertEqual(git('worktree', 'list', '--porcelain'), before)
                    self.assertEqual(list((Path(work) / '.reference').iterdir()), [])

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
