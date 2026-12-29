"""Keep role-specific catalogs separate while preserving shared source guards."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import handoff_cases as cases


class HandoffSourceScopeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        for role in ('authority', 'denial'):
            for name in cases.COMMON + cases.DRIVERS[role]:
                path = self.root / 'tools/reference' / (name + '.py')
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('synthetic source: ' + name)
            for name in cases.DATA[role]:
                path = self.root / 'evidence/s05' / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('synthetic input: ' + name)
        subprocess.run(['git', 'add', '.'], cwd=self.root, check=True)
        subprocess.run(['git', '-c', 'user.name=Synthetic', '-c', 'user.email=synthetic@example.invalid',
                        'commit', '-qm', 'synthetic input binding'], cwd=self.root, check=True)
        self.commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=self.root, text=True).strip()
        self.patch = patch.object(cases, 'ROOT', self.root)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def change(self, path):
        (self.root / path).write_text('changed')

    def test_denial_catalog_change_does_not_invalidate_unrelated_authority_capture(self):
        before = cases.sources('authority', self.commit, current=True)
        self.change('tools/reference/denial_corpus_cases.py')
        self.assertEqual(cases.sources('authority', self.commit, current=True), before)
        with self.assertRaisesRegex(ValueError, 'source or input changed'):
            cases.sources('denial', self.commit, current=True)

    def test_shared_producer_change_reopens_both_roles(self):
        expected = cases.sources('authority', self.commit, current=True)
        self.change('tools/reference/handoff_cases.py')
        with patch('subprocess.check_output', wraps=subprocess.check_output) as git:
            self.assertEqual(cases.sources('authority', self.commit, current=False), expected)
            git.assert_called_once()
        for role in ('authority', 'denial'):
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, 'source or input changed'):
                cases.sources(role, self.commit, current=True)

    def test_authority_fixture_change_reopens_authority(self):
        self.change('evidence/s05/resolver-stale-referral-inputs.json')
        with self.assertRaisesRegex(ValueError, 'source or input changed'):
            cases.sources('authority', self.commit, current=True)
        cases.sources('denial', self.commit, current=True)


if __name__ == '__main__':
    unittest.main()
