"""Mutation checks for current-source listener TLS replay qualification."""

import json
import unittest

from runtime_test_fixture import REQUALIFIED_EVIDENCE_FIXTURE, recorded_runtime
from verify_s03_listener_tls_harness import FOLDER, PRE_TTL, validate, validate_repetition


def report(name):
    return json.loads((FOLDER / name).read_bytes())


class ListenerTlsHarnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(recorded_runtime(REQUALIFIED_EVIDENCE_FIXTURE, 'verify_s03_listener_tls_harness'))

    def test_archive_still_checks_handshake_outcomes(self):
        previous = json.loads((PRE_TTL / 'a.json').read_bytes())
        validate(previous, current=False)
        previous['repetitions'][0][0]['handshake_branches'].pop()
        with self.assertRaisesRegex(ValueError, 'handshake conditions are not both mapped'):
            validate(previous, current=False)

    def test_two_builds_map_four_candidates_without_acceptance_credit(self):
        result = validate_repetition([report('a.json'), report('b.json')])
        self.assertEqual(result['candidate_pairs'], 4)
        self.assertEqual(result['physical_executions'], 20)
        self.assertEqual(result['accepted_pairs'], 0)

    def test_reject_missing_handshake_condition(self):
        current = report('a.json')
        current['repetitions'][0][0]['handshake_branches'].pop()
        with self.assertRaisesRegex(ValueError, 'handshake conditions are not both mapped'):
            validate(current)

    def test_reject_timeout_count_relabelled_as_success(self):
        current = report('a.json')
        for repetition in current['repetitions']:
            repetition[4]['handshake_branches'][0]['true_count'] = 1
            repetition[4]['handshake_branches'][0]['false_count'] = 0
        with self.assertRaisesRegex(ValueError, 'handshake path does not isolate'):
            validate(current)

    def test_reject_reused_profile(self):
        current = report('a.json')
        current['repetitions'][1][0]['profile_sha256'] = current['repetitions'][0][0]['profile_sha256']
        with self.assertRaisesRegex(ValueError, 'application or artifact identity differs'):
            validate(current)

    def test_reject_reused_independent_build(self):
        first, second = report('a.json'), report('b.json')
        second['build']['binary_sha256'] = first['build']['binary_sha256']
        for rows in second['repetitions']:
            for row in rows:
                row['binary_sha256'] = second['build']['binary_sha256']
        with self.assertRaisesRegex(ValueError, 'builds or profiles were reused'):
            validate_repetition([first, second])


if __name__ == '__main__':
    unittest.main()
