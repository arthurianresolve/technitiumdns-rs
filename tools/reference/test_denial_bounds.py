"""Controls for the signed denial boundary replay and its failing baseline."""

import copy
import unittest

from runtime_test_fixture import check_replay
from denial_bound_cases import schedule
from denial_corpus_cases import FOLDER, cases
from denial_replay import pinned
from validation_lifetime_cases import schedule as ds_schedule
from verify_denial_bounds import (ARCHIVE_REPORT, ARCHIVE_REPORT_SHA, BEFORE_SHA, CURRENT_REPORT,
                                  CURRENT_REPORT_SHA, SECOND, validate, verify)


class DenialBoundsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = pinned(FOLDER / 'bounds-before.json.gz', BEFORE_SHA)
        cls.after = pinned(CURRENT_REPORT, CURRENT_REPORT_SHA)
        cls.archive = pinned(ARCHIVE_REPORT, ARCHIVE_REPORT_SHA)

    def test_schedules_have_distinct_corpus_ids_and_pinned_counts(self):
        ordinary = {case['case_id'] for case, _ in cases()}
        ds = {p['case'] for p in ds_schedule()}
        bounds = {p['case'] for p in schedule()}
        self.assertEqual((len(ordinary), len(ds), len(bounds), len(ordinary | ds | bounds)), (59, 6, 6, 71))
        common = dict(processes=72, replies=192, anchors=66)
        expected = dict(before=dict(common, peers=576), after=dict(common, peers=584))
        self.assertEqual(check_replay(self, verify, self.after), expected)

    def test_archived_report_is_only_valid_for_historical_replay(self):
        self.assertEqual(validate(self.archive, before=False, require_current=False),
                         dict(processes=72, replies=192, peers=584, anchors=66))
        with self.assertRaisesRegex(ValueError, 'denial capture identity differs'):
            validate(self.archive, before=False, require_current=True)

    def rejected(self, index, change, *, before=False):
        report = copy.deepcopy(self.before if before else self.after)
        change(report['rows'][index])
        with self.assertRaises(ValueError):
            validate(report, before=before, require_current=False)

    def test_exact_expiration_needs_wall_time_ad_and_no_retention(self):
        for i in (17, 33):
            for change in (
                lambda r: r['replies'][0].update(after_ns=(r['generated'] + 1) * SECOND),
                lambda r: r['replies'][0].update(flags=0x8183),
                lambda r: r['replies'][1]['authority'][0].update(ttl=1),
                lambda r: r['replies'][1]['peer'].clear(),
                lambda r: r['replies'][1]['snapshot'].update(cache_entries=1),
                lambda r: r['replies'][0]['snapshot'].update(failure_entries=1),
            ):
                with self.subTest(index=i, change=change):
                    self.rejected(i, change)
            self.rejected(i, lambda r: r['replies'][0].update(ede=[]), before=True)
            self.rejected(i, lambda r: r['replies'][1]['snapshot'].update(failure_entries=0), before=True)

    def test_ttl_bound_cannot_be_substituted_or_extended(self):
        self.rejected(4, lambda r: r['supplied'][2].update(ttl=60))
        self.rejected(6, lambda r: r['supplied'][3].update(ttl=60))
        self.rejected(8, lambda r: r['signatures'][-1].update(original_ttl=60))
        self.rejected(10, lambda r: r['replies'][2].update(offset_ns=10))
        self.rejected(12, lambda r: r['replies'][2]['authority'][2].update(ttl=3))
        self.rejected(14, lambda r: r['replies'][3]['peer'].clear())
        self.rejected(15, lambda r: r['authority'][0].update(data='wrong SOA minimum'))

    def test_chain_order_context_and_signer_are_bound(self):
        self.rejected(2, lambda r: r['supplied'][2].update(rdata_sha256=['0' * 64]))
        self.rejected(3, lambda r: r['authority'].reverse())
        self.rejected(3, lambda r: r.update(anchor='0' * 64))
        self.rejected(1, lambda r: r['signatures'][-1].update(signer='example.'))
        self.rejected(6, lambda r: r.update(process=self.after['rows'][0]['process']))
        self.rejected(19, lambda r: r['replies'][1]['peer'][0].update(flags=0))
        self.rejected(35, lambda r: r['replies'][0].update(flags=0x81a3))


if __name__ == '__main__':
    unittest.main()
