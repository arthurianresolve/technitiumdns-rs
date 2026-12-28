"""Rejection controls for the S05-ECS-001 failure-to-answer transition."""

import copy
import unittest

from denial_replay import pinned
from verify_iterative_recovery import S05, check_trial, validate


REPORT = S05 / 'iterative-recovery/report.json.gz'
DIGEST = 'a736e43706cfb9cc884e8a34fd9b77714182ad13311702f7c94250adc983ec60'


class IterativeRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = pinned(REPORT, DIGEST)

    def test_signed_repair_in_both_validation_orders(self):
        self.assertEqual(validate(self.report, require_current=False), dict(daemons=4, reads=16, exchanges=34))

    def test_original_and_capture_identity(self):
        for change, reason in (
                (lambda r: r.update(original_sha256='0' * 64), 'source or inputs'),
                (lambda r: r.update(namespace=r['parent']), 'namespace'),
                (lambda r: r['sources'].remove('tools/reference/independent_dnssec.py'), 'dependency'),
                (lambda r: r['trials'][0].update(process=r['trials'][1]['process']), 'process'),
                (lambda r: r['trials'][1].update(anchor=r['trials'][3]['anchor']), 'fixture key')):
            record = copy.deepcopy(self.report)
            change(record)
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                validate(record, require_current=False)

    def test_reject_unsafe_admission_and_incomplete_recovery(self):
        for index, change, reason in (
                (0, lambda r: r['leaves'][0].update(options=[]), 'leaf address'),
                (0, lambda r: r['state']['budget'].update(cache_entries=1), 'cache or ownership'),
                (1, lambda r: r['peer'].append(['127.0.0.15:53', 'lab.example.com.', 1]), 'peer work'),
                (1, lambda r: r.update(address='192.0.2.1'), 'client response'),
                (2, lambda r: r['peer'].pop(), 'peer work'),
                (2, lambda r: r['leaves'][0].update(options=[[8, '00011818c63364']]), 'leaf address'),
                (2, lambda r: r['state']['budget'].update(failure_entries=1), 'cache or ownership'),
                (2, lambda r: r.update(flags=0x8180), 'client response'),
                (2, lambda r: r.update(ttl=[60, 0]), 'client response'),
                (3, lambda r: r.update(signature='0' * 64), 'client response'),
                (3, lambda r: r.update(client='127.0.0.32'), 'client response'),
                (3, lambda r: r['state'].update(cache_hits=True), 'lookup or physical'),
                (3, lambda r: r['state']['budget'].update(cache_reserved_bytes=0), 'cache or ownership')):
            trial = copy.deepcopy(self.report['trials'][1])
            change(trial['replies'][index])
            with self.subTest(index=index, reason=reason), self.assertRaisesRegex(ValueError, reason):
                check_trial(trial, True)
