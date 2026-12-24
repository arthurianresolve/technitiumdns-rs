"""Regression controls for the shared UDP adoption decision."""

import unittest

from verify_udp_queue import compare


def sample(sequence, throughput, loss=0, latency=100, cpu=100):
    return dict(sequence=sequence, cpu_ticks=cpu,
                profiles=dict(saturation=dict(correct_per_s=throughput, loss=loss),
                              low=dict(p99_us=latency, loss=0), recovery=dict(loss=0), overload=dict(loss=0)))


class AdoptionRule(unittest.TestCase):
    def test_inclusive_margins_and_independent_failures(self):
        def decision(speed=105, **kwargs):
            return compare([sample(0, 100)], [sample(1, speed, **kwargs)])['passed']

        self.assertTrue(decision(latency=105, cpu=105))
        self.assertFalse(decision(speed=104.99))
        self.assertFalse(decision(latency=105.01))
        self.assertFalse(decision(cpu=106))
        self.assertFalse(decision(loss=1))

    def test_better_total_loss_cannot_offset_one_losing_pair(self):
        bases = [sample(0, 100, loss=10), sample(2, 100), sample(4, 100)]
        candidates = [sample(1, 200), sample(3, 110, loss=1), sample(5, 120)]
        result = compare(bases, candidates)
        self.assertEqual(result['extra_loss_pairs'], 1)
        self.assertEqual(result['loss_free_saturation_pairs'], 1)
        self.assertEqual(result['throughput'], 1.2)
        self.assertFalse(result['passed'])

    def test_loss_free_diagnostic_cannot_replace_the_decision(self):
        bases = [sample(0, 100, loss=1), sample(2, 100), sample(4, 100, loss=1)]
        candidates = [sample(1, 103), sample(3, 150), sample(5, 104)]
        result = compare(bases, candidates)
        self.assertEqual(result['throughput'], 1.04)
        self.assertEqual(result['loss_free_median'], 1.5)
        self.assertFalse(result['passed'])

    def test_no_loss_free_pair_is_missing_evidence(self):
        self.assertIsNone(compare([sample(0, 100, loss=1)], [sample(1, 110)])['loss_free_median'])
