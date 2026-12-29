"""Check that registered replay preserves the published open diagnostic finding."""

import shutil
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import verify_doh_fin_comparison as publication


class FinPublicationTests(unittest.TestCase):
    def test_published_cohort_retains_every_diagnostic_difference(self):
        result = publication.verify()
        self.assertEqual(len(result['diagnostic_differences']), 8)
        self.assertTrue(all(row['disposition'] == 'open compatibility finding'
                            for row in result['diagnostic_differences']))

    def test_replacing_execution_metadata_is_rejected(self):
        self.reject_replacement('execution.json')

    def test_replacing_diagnostic_summary_is_rejected(self):
        self.reject_replacement('comparison.json')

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
