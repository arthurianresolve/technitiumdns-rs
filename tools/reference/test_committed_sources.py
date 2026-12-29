"""The verifier must hash each committed blob exactly once per manifest."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from committed_sources import source_digests


class CommittedSourceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        subprocess.run(['git', 'init', '-q'], cwd=self.root, check=True)
        self.files = {'empty': b'', 'two words': b'\n\x00\xff\n', 'nested/body': b'no newline'}
        (self.root / 'nested').mkdir()
        for name, data in self.files.items():
            (self.root / name).write_bytes(data)
        subprocess.run(['git', 'add', '.'], cwd=self.root, check=True)
        self.tree = subprocess.check_output(['git', 'write-tree'], cwd=self.root, text=True).strip()

    def test_one_batch_preserves_binary_boundaries_and_ignores_worktree_edits(self):
        (self.root / 'two words').write_bytes(b'changed')
        expected = {name: hashlib.sha256(data).hexdigest() for name, data in self.files.items()}
        with patch('subprocess.check_output', wraps=subprocess.check_output) as git:
            self.assertEqual(source_digests(self.root, self.tree, iter(self.files)), expected)
            git.assert_called_once()

    def test_cache_archives_share_one_batch_and_current_checks_still_read_disk(self):
        import admission_cache_refresh
        import cache_state_refresh

        expected = {name: hashlib.sha256(data).hexdigest() for name, data in self.files.items()}
        for case in (admission_cache_refresh, cache_state_refresh):
            with self.subTest(case=case.__name__), patch.multiple(case, ROOT=self.root, SOURCES=tuple(self.files)):
                path = self.root / 'empty'
                path.write_bytes(b'')
                with patch('subprocess.check_output', wraps=subprocess.check_output) as git:
                    self.assertEqual(case.sources(self.tree, current=True), expected)
                    git.assert_called_once()
                    self.assertEqual(git.call_args.args[0], ['git', 'cat-file', '--batch'])
                path.write_bytes(b'edited')
                with patch('subprocess.check_output', wraps=subprocess.check_output) as git:
                    self.assertEqual(case.sources(self.tree, current=False), expected)
                    git.assert_called_once()
                with self.assertRaisesRegex(ValueError, 'producer source changed'):
                    case.sources(self.tree, current=True)

    def test_native_cache_recipes_bind_batch_reader_and_reject_legacy_current_builds(self):
        import admission_cache_refresh
        import cache_state_refresh

        for case in (admission_cache_refresh, cache_state_refresh):
            with self.subTest(case=case.__name__):
                self.assertIn('tools/reference/committed_sources.py', case.SOURCES)
                for schema in (True, 1, None, 3):
                    with self.assertRaisesRegex(ValueError, 'build schema'):
                        case.sources(self.tree, current=True, schema=schema)

    def test_native_cache_collectors_can_read_each_pinned_build_before_compilation(self):
        import verify_admission_cache_refresh
        import verify_cache_state_refresh
        from reviewed_evidence import verify_group

        for gate, count in ((verify_admission_cache_refresh, 8), (verify_cache_state_refresh, 13)):
            with self.subTest(gate=gate.__name__):
                path = gate.FOLDER / 'report.json'
                verify_group(gate.case.ROOT, [path], gate.GROUP_SHA, gate.FOLDER.name)
                self.assertEqual(gate.validate(json.loads(path.read_bytes()), current=False), count)

    def test_missing_blob_directory_and_extra_request_are_rejected(self):
        for name in ('missing', 'nested', 'empty\nother', 'empty\0other'):
            with self.subTest(path=name), self.assertRaises(ValueError):
                source_digests(self.root, self.tree, ['empty', name])

    def test_archived_producer_manifests_use_one_batch_and_current_checks_reject_edits(self):
        import cache_maintenance_evidence
        import doq_views_evidence
        import forwarding_index_evidence
        import native_integration_evidence

        expected = {name: hashlib.sha256(data).hexdigest() for name, data in self.files.items()}
        for module in (cache_maintenance_evidence, doq_views_evidence,
                       native_integration_evidence, forwarding_index_evidence):
            with self.subTest(module=module.__name__), patch.multiple(
                    module, ROOT=self.root, SOURCES=tuple(self.files)):
                def manifest(current):
                    if module is forwarding_index_evidence:
                        return module.source_manifest(self.tree, module.SOURCES, current=current)
                    return module.source(self.tree, current=current)

                (self.root / 'empty').write_bytes(b'')
                self.assertEqual(manifest(True), expected)
                (self.root / 'empty').write_bytes(b'edited')
                with patch('subprocess.check_output', wraps=subprocess.check_output) as git:
                    self.assertEqual(manifest(False), expected)
                    git.assert_called_once()
                    self.assertEqual(git.call_args.args[0], ['git', 'cat-file', '--batch'])
                with self.assertRaisesRegex(ValueError, 'dirty|uncommitted'):
                    manifest(True)

    def test_truncated_or_surplus_output_is_rejected(self):
        for data in (b'abc blob 2\na\n', b'abc blob 0\n\nextra'):
            with self.subTest(data=data), patch('subprocess.check_output', return_value=data):
                with self.assertRaises(ValueError):
                    source_digests(self.root, self.tree, ['empty'])
