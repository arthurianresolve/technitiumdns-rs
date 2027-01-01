"""Reject ECS physical evidence that merges copies or promotes open review."""

import copy
import json
from pathlib import Path
import unittest

from runtime_test_fixture import S03_COHORT_FIXTURE, recorded_runtime
import ecs_maximum_copies as evidence


class EcsMaximumPhysicalCopies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(recorded_runtime(S03_COHORT_FIXTURE, 'ecs_maximum_copies'))
        cls.report = json.loads(evidence.REPORT.read_bytes())

    def reject(self, mutate):
        altered = copy.deepcopy(self.report)
        mutate(altered)
        with self.assertRaises((ValueError, KeyError)):
            evidence.validate(altered)

    def test_candidate_report_keeps_second_copy_uncredited(self):
        result = evidence.validate(self.report)
        self.assertEqual(result['processes'], 8)
        self.assertEqual(result['instrumented_profiles'], 4)
        self.assertEqual(result['active_record'], 5259)
        self.assertEqual(result['zero_in_observed_profiles'], 5977)
        self.assertEqual(result['pair_credit'], 0)
        self.assertFalse(result['global_exclusion'])
        self.assertEqual(evidence.verify(), result)

    def test_unknown_executable_cannot_borrow_a_counter_layout(self):
        with self.assertRaisesRegex(ValueError, 'unregistered ECS maximum counter layout'):
            evidence.layout('0' * 64)

    def test_dd8d_build_has_its_own_physical_record_layout(self):
        self.assertEqual(
            evidence.layout('50a3a033dfa1f7d9c1ba36cfe74878b4a7a93d28693eaecd35b0fb0e1e2293b5'),
            ((5259, 5977), [1288, 12, 1288, 29]),
        )

    def test_b882_build_has_its_own_physical_record_layout(self):
        self.assertEqual(
            evidence.layout('be94763140c7c795cdc37310c979f7259e3c6091c7faed5e02941d41dcf52d14'),
            ((5259, 5977), [1288, 12, 1288, 29]),
        )

    def test_ce030_build_has_its_own_physical_record_layout(self):
        self.assertEqual(
            evidence.layout('c0a110755a70e44f66a94126a1623b768c3eb0e03e31dcf3c3dacd2f200222ac'),
            ((5259, 5977), [1331, 12, 1331, 29]),
        )

    def test_boolean_zero_cannot_replace_a_measured_counter(self):
        def mutate(report):
            row = next(item for item in report['observations'] if item['role'] == 'instrumented')
            row['blocks'][1]['counters'][0] = False
        self.reject(mutate)

    def test_swapping_physical_blocks_is_rejected(self):
        row = next(item for item in self.report['observations']
                   if item['role'] == 'instrumented' and item['case'] == 'ipv4')
        self.reject(lambda report: report['observations'][report['observations'].index(row)]
                    ['blocks'].reverse())

    def test_merged_counter_values_are_rejected(self):
        index = next(i for i, row in enumerate(self.report['observations'])
                     if row['role'] == 'instrumented' and row['case'] == 'ipv4')
        self.reject(lambda report: report['observations'][index]['blocks'][1].update(
            counters=report['observations'][index]['blocks'][0]['counters']))

    def test_inactive_copy_is_not_a_global_exclusion(self):
        self.reject(lambda report: report.update(
            measured_zero_scope='record 5977 is unreachable and excluded'))

    def test_pair_credit_cannot_be_added(self):
        self.reject(lambda report: report.update(pair_credit=1))

    def test_missing_observation_is_rejected(self):
        self.reject(lambda report: report['observations'].pop())


if __name__ == '__main__':
    unittest.main()
