"""Mutation controls for the current-source signed authority pair."""

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import runtime_source
import verify_s05_integrated_authority_current as verifier


class CurrentIntegratedAuthorityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        for path in verifier.FOLDER.glob('*.json'):
            (self.folder / path.name).write_bytes(path.read_bytes())

    def run_verifier(self, *, require_current=True):
        with patch.object(verifier, 'FOLDER', self.folder), patch.object(verifier, 'verify_group'):
            return verifier.verify(require_current=require_current)

    def read(self, name):
        return json.loads((self.folder / name).read_bytes())

    def write(self, name, record):
        (self.folder / name).write_text(json.dumps(record))

    def test_pinned_authority_pair_remains_archive_qualified(self):
        result = self.run_verifier(require_current=False)
        self.assertEqual((result['runs'], result['authority_controls']), (2, 94))

    def test_current_source_mode_rejects_the_stale_pool_snapshot(self):
        with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
            self.run_verifier(require_current=True)

    def test_archive_mode_accepts_the_pinned_capture_without_current_source_credit(self):
        result = self.run_verifier(require_current=False)
        self.assertEqual(result['review_status'], 'independent review pending')

    def test_archive_mode_does_not_require_capture_source_to_match_head(self):
        with patch.object(runtime_source, 'same_runtime_source', return_value=False):
            result = self.run_verifier(require_current=False)
        self.assertEqual(result['review_status'], 'independent review pending')

    def test_results_must_match_the_frozen_baseline(self):
        with patch.object(verifier, 'same_record', return_value=False), \
                self.assertRaisesRegex(ValueError, 'frozen baseline'):
            self.run_verifier(require_current=False)

    def test_validation_peer_tree_substitution_is_rejected(self):
        build = self.read('build.json')
        build['peer']['tree'] = '0' * 40
        self.write('build.json', build)
        with self.assertRaisesRegex(ValueError, 'build identity'):
            self.run_verifier(require_current=False)

    def test_peer_binary_substitution_is_rejected(self):
        record = self.read('build.json')
        record['peer']['binary_sha256'] = '0' * 64
        self.write('build.json', record)
        with self.assertRaisesRegex(ValueError, 'binary lacks'):
            self.run_verifier(require_current=False)

    def test_shared_process_identity_across_repetitions_is_rejected(self):
        first = self.read('integrated-a.json')
        second = self.read('integrated-b.json')
        second['process_ids'][0] = first['process_ids'][0]
        self.write('integrated-b.json', second)
        build = self.read('build.json')
        build['reports']['integrated-b.json'] = verifier.sha256(self.folder / 'integrated-b.json')
        self.write('build.json', build)
        with self.assertRaisesRegex(ValueError, 'independent current integrated authority runs differ'):
            self.run_verifier(require_current=False)

    def test_missing_signed_control_is_rejected(self):
        record = self.read('integrated-a.json')
        record['results'].pop()
        self.write('integrated-a.json', record)
        build = self.read('build.json')
        build['reports']['integrated-a.json'] = verifier.sha256(self.folder / 'integrated-a.json')
        self.write('build.json', build)
        with self.assertRaisesRegex(ValueError, 'integrated route coverage differs|integrated proof controls missing'):
            self.run_verifier(require_current=False)


if __name__ == '__main__':
    unittest.main()
