"""Reject altered denials, cache ownership, case identities and compiled outcomes."""

import copy
import sys
import unittest

from denial_replay import pinned
from verify_minimized_cache import ROOT, S05, check_trial, validate

sys.path.insert(0, str(ROOT / 'tools/decision-coverage'))
import s05_minimized as decisions


FOLDER = S05 / 'minimized-cache'
REPORT = 'c2cff6177d957765ca7a1acc1d942259d74de73e29398c8c50d53a23ffe50059'
DECISIONS = 'c99e1fe1e4561e87ed8022432de501308c24860401d4c543bbbe92c935775eb9'


class MinimizedCacheTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = pinned(FOLDER / 'report.json.gz', REPORT)
        cls.profiles = pinned(FOLDER / 'decisions.json.gz', DECISIONS)

    def test_signed_adjacent_cache_and_ordinary_controls(self):
        self.assertEqual(validate(self.report, require_current=False), dict(daemons=4, reads=52, exchanges=66))
        self.assertEqual(decisions.validate(self.profiles, current=False),
                         dict(profiles=22, controls=22, daemon_processes=16))

    def test_capture_binding(self):
        for change, reason in (
                (lambda r: r.update(original_sha256='0' * 64), 'source or inputs'),
                (lambda r: r.update(namespace=r['parent']), 'namespace'),
                (lambda r: r['sources'].remove('tools/reference/capture_minimized_cache.py'), 'dependency'),
                (lambda r: r['trials'][0].update(process=r['trials'][1]['process']), 'process'),
                (lambda r: r['trials'][0].update(anchor=r['trials'][2]['anchor']), 'fixture key')):
            record = copy.deepcopy(self.report)
            change(record)
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                validate(record, require_current=False)

    def test_reject_cross_type_and_warm_corruption(self):
        for index, change, reason in (
                (0, lambda r: r['peer'][-1].__setitem__(2, 1), 'peer work'),
                (1, lambda r: r['peer'].append(['127.0.0.15:53', 'absent.lab.example.com.', 2]), 'peer work'),
                (2, lambda r: r['question'].__setitem__(3, 1), 'client identity'),
                (3, lambda r: r.update(flags=0x8183), 'verdict'),
                (4, lambda r: r['authority'][1].update(signature='0' * 64), 'proof'),
                (5, lambda r: r['authority'][1]['rr'].__setitem__(2, 'zz.lab.example.com. NS NSEC'), 'proof'),
                (6, lambda r: r.update(answer=[]), 'verdict'),
                (6, lambda r: r['peer'].pop(1), 'peer work'),
                (7, lambda r: r['ttl'].__setitem__(1, 0), 'lifetime'),
                (8, lambda r: r.update(flags=0x81a3), 'verdict'),
                (9, lambda r: r['state']['budget'].update(cache_entries=4), 'ownership'),
                (10, lambda r: r['state'].update(worker_failures=False), 'counters'),
                (11, lambda r: r['state']['budget'].update(cache_reserved_bytes=0), 'reservation'),
                (12, lambda r: r['state']['budget'].update(flights=1), 'ownership')):
            trial = copy.deepcopy(self.report['trials'][1])
            change(trial['replies'][index])
            with self.subTest(index=index, reason=reason), self.assertRaisesRegex(ValueError, reason):
                check_trial(trial, True)

    def test_reject_invalid_independence_witnesses(self):
        for change, reason in (
                (lambda r: r['sites']['translate_iterative'][0].reverse(), 'decision inputs'),
                (lambda r: r['rows'].pop('adapter-class-1'), 'missing or extra case'),
                (lambda r: r['rows']['adapter-nx-1'].update(binary=r['binaries']['daemon']['sha256']),
                 'another binary'),
                (lambda r: r['rows']['adapter-owner-1'].update(control='failed'), 'passing translation'),
                (lambda r: r['rows']['adapter-exact-2'].update(measured=r['rows']['adapter-nx-1']['measured']),
                 'passing translation'),
                (lambda r: r['rows']['adapter-type-2']['profile']['matches_iterative_negative'].update(calls=2),
                 'invocation'),
                (lambda r: r['rows']['adapter-nx-1']['profile']['matches_iterative_negative']['counts']
                 .__setitem__(3, [0, 0]), 'branch counts'),
                (lambda r: r['rows']['adapter-class-2']['profile']['translate_iterative'].update(bodies=[1]),
                 'selected body'),
                (lambda r: r['rows']['daemon-0-nx-2']['profile']['Backend7request'].update(bodies=[1, 0, 1]),
                 'selected body'),
                (lambda r: r['rows']['daemon-1-nx-1']['measured']['replies'][0].update(flags=0x8183),
                 'verdict'),
                (lambda r: r['rows']['daemon-0-exact-2']['control'].update(
                    process=r['rows']['daemon-0-exact-1']['control']['process']), 'process reused')):
            record = copy.deepcopy(self.profiles)
            change(record)
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                decisions.validate(record, current=False)
