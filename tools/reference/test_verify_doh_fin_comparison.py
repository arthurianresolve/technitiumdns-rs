"""Check current DoH FIN diagnostics and preserve the historical failing cohort."""

import json
import shutil
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import runtime_source
from runtime_test_fixture import INDEXED_CACHE_FIXTURE, recorded_runtime
import verify_doh_fin_comparison as publication


class FinPublicationTests(unittest.TestCase):
    def test_recorded_cohort_matches_the_frozen_original_diagnostics(self):
        with recorded_runtime(INDEXED_CACHE_FIXTURE, 'verify_doh_fin_comparison', 'compare_doh_fin'):
            result = publication.verify()
        self.assertEqual(result['diagnostic_differences'], [])

    def test_current_replay_rejects_runtime_drift(self):
        runtime_objects = runtime_source.runtime_objects

        def changed(root, revision):
            objects = runtime_objects(root, revision)
            if revision == 'HEAD':
                objects['crates/tdns-resolver/src/lib.rs'] = 'changed'
            return objects

        with recorded_runtime(INDEXED_CACHE_FIXTURE, 'verify_doh_fin_comparison', 'compare_doh_fin'), \
                patch.object(runtime_source, 'runtime_objects', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current'):
                publication.verify()

    def test_earlier_cohort_retains_every_diagnostic_difference(self):
        result = publication.verify_cohort(
            publication.ROOT / 'evidence/s05/doh-fin-comparison-74dd6c9e', current=False)
        self.assertEqual(len(result['diagnostic_differences']), 8)
        self.assertTrue(all(row['disposition'] == 'open compatibility finding'
                            for row in result['diagnostic_differences']))

    def test_independent_schema_six_repetition_preserves_frozen_originals(self):
        result = publication.check_publication(
            publication.ROOT / 'evidence/s05/doh-fin-comparison-2da0701a', {
                'execution.json': 'a2eca3c3ef73cfbef488347936f79a526934bda69893fef6c4a023732a2d7156',
                'comparison.json': '53106fc4daf34bdfd973bb298527bb686813a7686bce8877a29a7d99847a66b9',
            }, current=False)
        self.assertEqual(result['diagnostic_differences'], [])

    def test_replacing_execution_metadata_is_rejected(self):
        self.reject_replacement('execution.json')

    def test_replacing_diagnostic_summary_is_rejected(self):
        self.reject_replacement('comparison.json')

    def test_replacing_rust_qualification_is_rejected(self):
        metadata = json.loads((publication.COHORT / 'execution.json').read_text())
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            record = root / metadata['rust_qualification']['record']
            record.parent.mkdir(parents=True)
            record.write_text('{}\n')
            with patch.object(publication, 'ROOT', root):
                with self.assertRaisesRegex(ValueError, 'FIN Rust qualification digest differs'):
                    publication.verify()

    def reject_replacement(self, name):
        with tempfile.TemporaryDirectory() as temporary:
            cohort = Path(temporary) / 'cohort'
            shutil.copytree(publication.COHORT, cohort)
            (cohort / name).write_text('{}\n')
            with patch.object(publication, 'COHORT', cohort):
                with self.assertRaisesRegex(ValueError, 'FIN publication digest differs'):
                    publication.verify()


if __name__ == '__main__':
    unittest.main()
