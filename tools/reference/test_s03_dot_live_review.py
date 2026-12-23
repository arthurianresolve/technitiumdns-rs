"""Reject unbounded clocks, wrong reaper results and ambiguous invocations."""

import json
import unittest

from s03_dot_live_review import pairs, validate
from verify_current_transport import ROOT, GROUPS


def read(name):
    return json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())


class DotLivenessReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base, cls.extensions, cls.linked = (read(name) for name in ('map', 'transport-extensions', 'linked'))
        cls.reports = {group: read(group) for group in (*GROUPS, 'http', 'proxy', 'http-upstream', 'bind')}

    def check(self, report):
        return validate(ROOT, self.base, self.extensions, report, self.reports, self.linked)

    def test_exact_application_outcomes_on_both_builds(self):
        for case in ('idle', 'renew', 'age'):
            for build in ('ordinary', 'outcome'):
                report = read('dot-live')
                report['trials'][1][case][build]['closed'] = [0] if case == 'renew' else []
                with self.subTest(case=case, build=build), self.assertRaises(ValueError):
                    self.check(report)
        report = read('dot-live')
        report['trials'][0]['age']['ordinary']['replies'].pop()
        with self.assertRaises(ValueError):
            self.check(report)

    def test_both_process_lifetimes_must_bound_the_skipped_age(self):
        self.assertTrue(self.check(read('dot-live')))
        for build in ('ordinary', 'instrumented'):
            for case, values in (('idle', (0, 20 * 10**9, 60 * 10**9, True)),
                                 ('age', (60 * 10**9, 70 * 10**9, 61.0 * 10**9))):
                for value in values:
                    report = read('dot-live')
                    report['trials'][1][case]['elapsed_ns'][build] = value
                    with self.subTest(build=build, case=case, value=value), self.assertRaisesRegex(ValueError, 'proof bounds'):
                        self.check(report)
        report = read('dot-live')
        report['trials'][0]['renew']['elapsed_ns'].pop('ordinary')
        with self.assertRaisesRegex(ValueError, 'proof bounds'):
            self.check(report)

    def test_clock_and_profile_identity_are_required(self):
        report = read('dot-live')
        report['clock'] = 'clock_gettime(CLOCK_REALTIME)'
        with self.assertRaisesRegex(ValueError, 'clock'):
            self.check(report)
        report = read('dot-live')
        report['trials'][0]['idle']['profile_sha256'] = self.reports['bind']['trials'][0]['ephemeral/recovered']['profile_sha256']
        with self.assertRaisesRegex(ValueError, 'profile reused'):
            self.check(report)

    def test_both_trials_must_identify_the_reaper_invocations(self):
        self.assertEqual(len(pairs(self.extensions, read('dot-live'))), 2)
        for n in range(2):
            for case, key, value in (('idle', '49.0', [1, 0, 1]), ('idle', '50.0', [1, 0, 1]),
                                      ('renew', '49.0', [1, 1, 2]), ('age', '50.0', [1, 2, 3])):
                report = read('dot-live')
                report['trials'][n][case]['extensions'][key] = value
                with self.subTest(trial=n, case=case, key=key), self.assertRaises(ValueError):
                    pairs(self.extensions, report)
