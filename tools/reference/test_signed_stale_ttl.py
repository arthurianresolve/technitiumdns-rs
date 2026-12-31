"""Controls for signed address and denial reuse when an upstream becomes unavailable."""

import copy
import unittest

from runtime_test_fixture import check_replay
from denial_replay import pinned
from verify_signed_stale_ttl import (ARCHIVE_REPORT, ARCHIVE_REPORT_SHA, REPORT, REPORT_SHA, SECOND,
                                     check_trial, validate, verify)


class SignedStaleTtlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = pinned(REPORT, REPORT_SHA)

    def test_current_source_signed_stale_schedule(self):
        expected = dict(processes=20, replies=160, peers=196)
        self.assertEqual(check_replay(self, verify, self.report), expected)

    def test_archived_report_is_only_valid_for_historical_replay(self):
        archived = pinned(ARCHIVE_REPORT, ARCHIVE_REPORT_SHA)
        self.assertEqual(validate(archived, require_current=False),
                         dict(processes=20, replies=160, peers=196))
        with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
            validate(archived, require_current=True)

    def reject(self, index, change, reason):
        row = copy.deepcopy(self.report['rows'][index])
        change(row)
        with self.assertRaisesRegex(ValueError, reason):
            check_trial(row, self.report['rows'][index]['profile'], index)

    def test_signature_limit_overrides_advertised_ttl_on_every_read(self):
        for index in (0, 1, 2, 3, 4, 5, 6, 7):
            with self.subTest(index=index):
                self.reject(index, lambda r: r['replies'][2]['answers'][0].update(ttl=3), 'TTL differs')
                self.reject(index, lambda r: r['replies'][3]['answers'][1].update(ttl=2), 'TTL differs')
        self.reject(3, lambda r: r['replies'][2].update(ede=[]), 'EDE')
        self.reject(7, lambda r: r['replies'][2].update(flags=0x8180), 'AD')

    def test_exact_expiration_requires_peer_work_and_no_cached_reply(self):
        for index in (3, 7, 8, 9):
            with self.subTest(index=index):
                self.reject(index, lambda r: r['replies'][4].update(after_ns=(r['generated'] + 5) * SECOND),
                            'boundary')
                self.reject(index, lambda r: r['replies'][4]['peer'].clear(), 'peer count')
                self.reject(index, lambda r: r['replies'][4].update(answers=r['supplied']), 'generation')
                self.reject(index, lambda r: r['replies'][5].update(ede=[3]), 'EDE')
                self.reject(index, lambda r: r['replies'][6].update(answers=r['supplied']), 'generation')
                self.reject(index, lambda r: r['replies'][7].update(peer=r['replies'][6]['peer']), 'peer count')

    def test_proof_generation_lifetime_and_isolation(self):
        self.reject(8, lambda r: r['data'][1].update(data='not the signed interval'), 'geometry')
        self.reject(9, lambda r: r['signatures'][-2].update(expiration=r['generated'] + 60), 'lifetime')
        self.reject(9, lambda r: r['replies'][3]['authority'].pop(), 'proof')
        self.reject(6, lambda r: r['replacement'][0].update(rdata_sha256=['0' * 64]), 'address generation')
        report = copy.deepcopy(self.report)
        report['rows'][1]['anchor'] = report['rows'][0]['anchor']
        with self.assertRaisesRegex(ValueError, 'anchor'):
            validate(report, require_current=False)
