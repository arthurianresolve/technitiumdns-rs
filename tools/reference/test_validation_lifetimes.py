"""Mutation checks for paired DS validation, denial proof TTLs and resource accounting."""

import copy
import gzip
import json
import unittest

from runtime_test_fixture import check_replay
from denial_replay import ADMISSION_DOCS, POOL_DOCS, PRE_ACCOUNTING, PRE_DESCRIPTORS, PRE_RELOAD, pinned
from validation_lifetime_cases import BEFORE
from verify_validation_lifetimes import (ARCHIVE_REPORT, ARCHIVE_REPORT_SHA, CURRENT_REPORT,
                                         CURRENT_REPORT_SHA, validate, validate_before_rebuild, verify)


class ValidationLifetimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = pinned(CURRENT_REPORT, CURRENT_REPORT_SHA)
        cls.archive = pinned(ARCHIVE_REPORT, ARCHIVE_REPORT_SHA)

    def test_rebuilt_before_image_requires_the_frozen_source_and_compile_profile(self):
        build = json.loads(BEFORE.read_bytes())
        validate_before_rebuild(build)
        for mutate in (
                lambda b: b['runtime_source']['objects'].update(crates='0' * 40),
                lambda b: b.update(features=[]),
                lambda b: b['cargo_args'].remove('--offline'),
                lambda b: b['environment'].update(CARGO_PROFILE_DEV_DEBUG='1'),
                lambda b: b['project_artifacts'][0].update(fresh=True)):
            with self.subTest(mutation=mutate):
                changed = copy.deepcopy(build)
                mutate(changed)
                with self.assertRaises(ValueError):
                    validate_before_rebuild(changed)

    def test_prior_capture_cannot_qualify_the_current_daemon(self):
        for folder in (PRE_RELOAD, PRE_DESCRIPTORS, ADMISSION_DOCS, POOL_DOCS, PRE_ACCOUNTING):
            with self.subTest(folder=folder.name):
                previous = json.loads(gzip.decompress((folder / 'lifetimes.json.gz').read_bytes()))
                self.assertEqual(validate(previous, require_current=False)['processes'], 104)
                with self.assertRaisesRegex(ValueError, 'denial capture identity differs'):
                    validate(previous)

    def test_paired_results(self):
        expected = dict(processes=104, replies=392, peers=dict(before=446, after=448), anchors=52)
        self.assertEqual(check_replay(self, verify, self.report), expected)

    def test_archive_report_is_only_valid_for_historical_replay(self):
        self.assertEqual(validate(self.archive, require_current=False),
                         dict(processes=104, replies=392,
                              peers=dict(before=446, after=448), anchors=52))
        with self.assertRaisesRegex(ValueError, 'denial capture identity differs'):
            validate(self.archive, require_current=True)

    def rejected(self, index, change):
        report = copy.deepcopy(self.report)
        change(report['rows'][index])
        with self.assertRaises(ValueError):
            validate(report, require_current=False)

    def test_both_the_original_failure_and_the_correction_are_required(self):
        for role, value in [(0, 14), (1, 59)]:
            for index in (12, 13, 20, 22, 24):
                def change(row):
                    result = row['runs'][role]['replies'][2]
                    (result['answers'] or result['authority'])[-1]['ttl'] = value
                with self.subTest(role=role, profile=index):
                    self.rejected(index, change)

    def test_fifo_index_charge_belongs_only_to_the_candidate_answer(self):
        before, after = [run['replies'][0]['snapshot'] for run in self.report['rows'][0]['runs']]
        self.assertEqual(after, dict(before, cache_reserved_bytes=before['cache_reserved_bytes'] + 48))
        for role, other in ((0, after), (1, before)):
            with self.subTest(role=role):
                self.rejected(0, lambda row: row['runs'][role]['replies'][0].update(snapshot=other))

    def test_zero_lifetime_has_no_charge_and_requires_fresh_validation(self):
        self.rejected(5, lambda row: row['runs'][1]['replies'][2]['snapshot'].update(
            validation_reuse_reserved_bytes=2322))
        self.rejected(11, lambda row: row['runs'][1]['replies'][0]['snapshot'].update(cache_entries=1))
        self.rejected(10, lambda row: row['runs'][1]['replies'][1]['peer'].pop())
        self.rejected(6, lambda row: row['runs'][1]['replies'][-1]['peer'].clear())

    def test_signature_identity_expiry_and_ad(self):
        self.rejected(4, lambda row: row['runs'][1]['replies'][2]['supplied'][1].update(ttl=0))
        self.rejected(16, lambda row: row['runs'][1]['replies'][-1].update(flags=0x81a0))
        self.rejected(18, lambda row: row['signatures'][-1].update(inception=row['generated']))
        self.rejected(22, lambda row: row['authority'].pop())

    def test_independent_processes_order_and_inputs(self):
        self.rejected(0, lambda row: row['runs'].reverse())
        self.rejected(1, lambda row: row['runs'][1].update(process=row['runs'][0]['process']))
        self.rejected(1, lambda row: row.update(anchor=self.report['rows'][0]['anchor']))
        self.rejected(0, lambda row: row['runs'][1]['replies'].pop())


if __name__ == '__main__':
    unittest.main()
