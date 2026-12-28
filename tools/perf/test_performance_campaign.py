"""Q042 plan checks reject target qualification without the required evidence."""

import copy
import json
import unittest

from verify_performance_campaign import DEFAULT_PLAN, verify


class PerformanceCampaignTests(unittest.TestCase):
    def setUp(self):
        self.plan = json.loads(DEFAULT_PLAN.read_text())

    def test_historical_and_target_scopes_remain_distinct(self):
        result = verify(self.plan)
        self.assertEqual(result['historical_campaign'], 'diagnostic-only')
        self.assertEqual(result['target_host_campaign'], 'unqualified')
        self.assertEqual(result['target_qualification_credit'], 0)
        self.assertEqual(result['missing_target_inputs'], 6)

    def test_shared_host_scope_cannot_be_substituted_for_target_hardware(self):
        changed = copy.deepcopy(self.plan)
        changed['target_host_campaign']['environment_scope'] = 'shared-host-loopback-diagnostic'
        with self.assertRaisesRegex(ValueError, 'cannot be qualified by shared-host data'):
            verify(changed)

    def test_missing_target_inputs_and_results_cannot_claim_qualification(self):
        changed = copy.deepcopy(self.plan)
        changed['target_host_campaign']['status'] = 'qualified'
        changed['target_host_campaign']['results'] = {'throughput': 1_000_000}
        with self.assertRaisesRegex(ValueError, 'cannot be qualified by shared-host data'):
            verify(changed)

    def test_missing_historical_report_is_rejected(self):
        changed = copy.deepcopy(self.plan)
        changed['historical_shared_host_campaign']['evidence'][0] = 'evidence/missing.json'
        with self.assertRaisesRegex(ValueError, 'historical evidence is missing'):
            verify(changed)


if __name__ == '__main__':
    unittest.main()
