"""Controls for the historical VM108 rate estimate."""

import json
import unittest

from q042_vm108 import estimate, paired_rates, pilot_rate
from verify_performance_campaign import ROOT


class Vm108PilotTests(unittest.TestCase):
    def test_rounding_preserves_headroom(self):
        for rate, expected in ((2, 1), (3999, 1000), (4000, 2000), (9999, 2000),
                               (10000, 5000), (19999, 5000), (20000, 10000)):
            self.assertEqual(pilot_rate(rate), expected)
        with self.assertRaises(ValueError):
            pilot_rate(1)

    def test_paired_estimate_is_diagnostic(self):
        result = estimate()
        self.assertEqual(result['target_credit'], 0)
        self.assertEqual(result['suggested_qps'], dict(warm=5000, negative=5000, cold=1000, mixed=2000))
        self.assertEqual(result['expected_60s'], {
            'warm': dict(offered=300000, correct_replies=300000, upstream_queries=0),
            'negative': dict(offered=300000, correct_replies=300000, upstream_queries=0),
            'cold': dict(offered=60000, correct_replies=60000, upstream_queries=60000),
            'mixed': dict(offered=120000, correct_replies=120000, upstream_queries=30000),
        })
        self.assertEqual(len(result['historical']), 2)
        for series in result['historical'].values():
            self.assertEqual(set(series), {'technitium', 'stock'})
            for phase, rate in result['suggested_qps'].items():
                for actor in series.values():
                    self.assertLessEqual(2 * rate, actor[phase]['median_qps'])

    def test_missing_peer_work_invalidates_calibration(self):
        report = json.loads((ROOT / 'evidence/s15/q042-7212323b/summary.json').read_bytes())
        report['diagnostic']['runs'][0]['samples']['mixed'][2] = 0
        with self.assertRaisesRegex(ValueError, 'accounting differs'):
            paired_rates(report)
