"""Bind transitive producer inputs while keeping unrelated helpers independent."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import insecure_child_cases as cases


class InsecureChildSourceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.reference = self.root / 'tools/reference'
        self.reference.mkdir(parents=True)
        for name, content in {
                'capture_insecure_child.py': 'import helper\nfrom second import value\n',
                'helper.py': 'import nested\n', 'nested.py': 'value = 1\n',
                'second.py': 'value = 2\n', 'unrelated.py': 'value = 3\n'}.items():
            (self.reference / name).write_text(content)
        (self.root / 'inputs.json').write_text('synthetic fixed inputs')
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        subprocess.run(['git', 'add', '.'], cwd=self.root, check=True)
        subprocess.run(['git', '-c', 'user.name=Synthetic', '-c', 'user.email=synthetic@example.invalid',
                        'commit', '-qm', 'synthetic dependencies'], cwd=self.root, check=True)
        self.commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=self.root, text=True).strip()
        self.root_patch = patch.object(cases, 'ROOT', self.root)
        self.data_patch = patch.object(cases, 'DATA', ('inputs.json',))
        self.root_patch.start()
        self.data_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.addCleanup(self.data_patch.stop)

    def test_nested_import_and_from_import_are_both_bound(self):
        result = cases.sources(self.commit, current=True)
        self.assertEqual(set(result), {'tools/reference/' + name for name in (
            'capture_insecure_child.py', 'helper.py', 'nested.py', 'second.py')} | {'inputs.json'})

    def test_nested_dependency_change_rejects_current_but_preserves_the_archive(self):
        before = cases.sources(self.commit, current=True)
        (self.reference / 'nested.py').write_text('value = 99\n')
        with self.assertRaisesRegex(ValueError, 'producer or dependency changed'):
            cases.sources(self.commit, current=True)
        self.assertEqual(cases.sources(self.commit, current=False), before)

    def test_unrelated_tool_change_does_not_change_this_producer(self):
        before = cases.sources(self.commit, current=True)
        (self.reference / 'unrelated.py').write_text('different unrelated tool\n')
        self.assertEqual(cases.sources(self.commit, current=True), before)

    def test_fixed_data_is_bound_alongside_source(self):
        (self.root / 'inputs.json').write_text('changed expected data')
        with self.assertRaisesRegex(ValueError, 'producer or dependency changed'):
            cases.sources(self.commit, current=True)


if __name__ == '__main__':
    unittest.main()
