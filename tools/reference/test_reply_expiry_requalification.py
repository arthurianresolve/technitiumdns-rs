"""Keep signature-expiry requalification narrow and source-bound."""

import gzip
import json
from pathlib import Path
import unittest

from runtime_test_fixture import checkout
from reply_expiry_requalification import CORRECTION_COMMIT, SCHEDULES, qualify_report_runtime


ROOT = Path(__file__).resolve().parents[2]


class ReplyExpiryRequalificationTests(unittest.TestCase):
    def report(self, campaign, revision):
        path = ROOT / f'evidence/s05/{campaign}/rust-{revision}.json.gz'
        report = json.loads(gzip.decompress(path.read_bytes()))
        return next(value for key, value in report.items() if key.startswith('stock'))

    def test_only_the_sixteen_reviewed_schedules_are_allowlisted(self):
        self.assertEqual(len(SCHEDULES), 16)
        self.assertEqual(len(set(SCHEDULES.values())), 16)

    def test_stale_report_requalifies_against_its_bound_fixture_and_capture(self):
        report = self.report('broad-expiry-routes', 'd91aae8d')
        self.assertIsNone(qualify_report_runtime(report, checkout(CORRECTION_COMMIT)))

    def test_current_report_still_uses_strict_current_source_check(self):
        report = self.report('native-zero-coexistence', '937718fd')
        self.assertIsNone(qualify_report_runtime(report, checkout(CORRECTION_COMMIT)))

    def test_stale_unlisted_schedule_is_rejected(self):
        report = self.report('broad-expiry-routes', 'd91aae8d')
        report['schedule'] = 'unlisted-schedule-v1'
        with self.assertRaisesRegex(ValueError, 'not eligible for reply-expiry requalification'):
            qualify_report_runtime(report, checkout(CORRECTION_COMMIT))

    def test_stale_capture_source_digest_is_rejected(self):
        report = self.report('broad-expiry-routes', 'd91aae8d')
        report['source_sha256'][SCHEDULES[report['schedule']]] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'source binding differs'):
            qualify_report_runtime(report, checkout(CORRECTION_COMMIT))

    def test_unrelated_capture_revision_is_rejected(self):
        report = self.report('broad-expiry-routes', 'd91aae8d')
        report['source_commit'] = '608c18b52783ccaefe7a9df9995f0f2b38a7ff45'
        with self.assertRaisesRegex(ValueError, 'requires the pinned d91aae8d capture'):
            qualify_report_runtime(report, checkout(CORRECTION_COMMIT))

    def test_equivalent_current_runtime_still_rejects_a_borrowed_snapshot(self):
        report = self.report('broad-expiry-routes', 'd91aae8d')
        report['source_commit'] = '51b5e338'
        with self.assertRaisesRegex(ValueError, 'runtime source snapshot differs from its commit'):
            qualify_report_runtime(report, checkout(CORRECTION_COMMIT))


if __name__ == '__main__':
    unittest.main()
