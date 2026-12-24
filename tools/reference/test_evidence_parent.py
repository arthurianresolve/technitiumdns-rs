"""Reject unbound, external and substituted build parents."""

import json
from pathlib import Path
import tempfile
import unittest

import evidence_parent as parent


class EvidenceParentControls(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.path = self.root / 'evidence/s05/fixture/report.json'
        self.path.parent.mkdir(parents=True)
        self.path.write_text(json.dumps(dict(build=dict(role='stock', binary_sha256='a' * 64))))
        self.ref = parent.reference(self.root, self.path)

    def test_exact_repository_reference_and_source_binding(self):
        result = parent.load_build(self.root, self.ref, {self.ref['path']: self.ref['sha256']})
        self.assertEqual(result['role'], 'stock')
        with self.assertRaisesRegex(ValueError, 'source manifest'):
            parent.load_build(self.root, self.ref, {self.ref['path']: '0' * 64})

    def test_reference_cannot_escape_repository_evidence(self):
        for path in ('/tmp/report.json', '../report.json', 'evidence/../outside/report.json',
                     'evidence//s05/fixture/report.json', 'evidence/s05/fixture/./report.json'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                parent.checked(self.root, dict(self.ref, path=path))

    def test_symlink_cannot_substitute_non_evidence_data(self):
        outside = self.root / 'outside.json'; outside.write_bytes(self.path.read_bytes())
        self.path.unlink(); self.path.symlink_to(outside)
        with self.assertRaises(ValueError):
            parent.checked(self.root, self.ref)

    def test_changed_parent_bytes_or_digest_are_rejected(self):
        with self.assertRaises(ValueError):
            parent.checked(self.root, dict(self.ref, sha256='0' * 64))
        self.path.write_text('{}')
        with self.assertRaises(ValueError):
            parent.checked(self.root, self.ref)

    def test_roles_and_reference_schema_are_exact(self):
        defaults = dict(daemon=self.path)
        self.assertEqual(parent.references(self.root, None, defaults), dict(daemon=self.ref))
        for value in ({}, dict(library=self.ref), dict(daemon=dict(self.ref, approval=True))):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parent.references(self.root, value, defaults)

    def test_parent_requires_build_metadata(self):
        self.path.write_text('{}'); ref = parent.reference(self.root, self.path)
        with self.assertRaisesRegex(ValueError, 'build metadata'):
            parent.load_build(self.root, ref, {ref['path']: ref['sha256']})

    def test_historical_source_inventory_is_not_rewritten(self):
        base = ('recipe.py', 'old-parent.json')
        self.assertIs(parent.source_paths(base, None), base)
        paths = parent.source_paths(base, dict(daemon=self.ref))
        self.assertEqual(paths, (*base, parent.SELF, self.ref['path']))


if __name__ == '__main__':
    unittest.main()
