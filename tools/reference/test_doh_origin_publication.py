"""The origin-port correction must preserve the frozen FIN and upstream findings."""

import copy
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import verify_native_doh_fin as publication


class DohOriginPublicationTests(unittest.TestCase):
    def test_corrected_archive_preserves_all_replies_and_other_findings(self):
        result = publication.verify_corrected(current=False)
        self.assertEqual(result['client_replies'], 84)
        self.assertEqual(result['reply_differences'], [])
        for row in result['upstream_comparisons']:
            self.assertEqual(set(row['rust_authorities']), {'peer.lab.example.com:8854'})
            self.assertEqual(row['rust_posts'], 5 if row['mode'] == 'rust-hickory' else 4)
            self.assertEqual(set(row['original_dnssec_ok']), {False})
            self.assertEqual(set(row['rust_dnssec_ok']), {True})
        self.assertEqual(result['independent_review'], 'pending')

    def test_old_missing_port_observation_is_preserved(self):
        old = publication.verify(current=False)
        row = next(r for r in old['upstream_comparisons'] if r['mode'] == 'rust-hickory')
        self.assertEqual(set(row['rust_authorities']), {'peer.lab.example.com'})

    def test_every_corrected_process_is_distinct_from_the_old_cohort(self):
        pids = []
        for directory in (publication.COHORT, publication.CORRECTED):
            for path in directory.glob('*-tls*-*.json'):
                pids.append(json.loads(path.read_bytes())['process'])
        self.assertEqual(len(pids), 24)
        self.assertEqual(len(set(pids)), 24)

    def test_omitting_a_port_cannot_count_as_corrected_authority(self):
        result = publication.verify_corrected(current=False)
        result['upstream_comparisons'][0]['rust_authorities'][0] = 'peer.lab.example.com'
        with self.assertRaisesRegex(ValueError, 'origin authority differs'):
            publication.require_corrected_origin(result)

    def test_missing_origin_measurements_do_not_count_as_a_match(self):
        original = publication.verify_corrected(current=False)
        for field in ('original_authorities', 'rust_authorities'):
            result = copy.deepcopy(original)
            result['upstream_comparisons'][0][field] = []
            with self.assertRaisesRegex(ValueError, 'origin authority differs'):
                publication.require_corrected_origin(result)
        original['upstream_comparisons'].pop()
        with self.assertRaisesRegex(ValueError, 'comparison set differs'):
            publication.require_corrected_origin(original)

    def test_corrected_frozen_reference_cannot_be_replaced(self):
        with TemporaryDirectory() as folder:
            cohort = Path(folder) / 'cohort'
            shutil.copytree(publication.CORRECTED, cohort)
            (cohort / 'reference.json').write_text('{}\n')
            with patch.object(publication, 'CORRECTED', cohort):
                with self.assertRaisesRegex(ValueError, 'publication digest differs'):
                    publication.verify_corrected(current=False)


if __name__ == '__main__':
    unittest.main()
