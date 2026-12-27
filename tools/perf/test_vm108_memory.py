"""Preserve peak observations even when a later Linux status read is lower."""

import unittest

from qualify_doq_cache import memory_sample, memory_summary


class MemorySampleTests(unittest.TestCase):
    def test_lower_terminal_hwm_cannot_erase_an_observed_peak(self):
        before = dict(rss_kib=5204, peak_kib=5300)
        cycles = [dict(replies=544, rss_kib=12084, hwm_kib=12100)]
        after = dict(rss_kib=11800, peak_kib=11900)
        summary = memory_summary(before, cycles, after)
        self.assertEqual(summary['peak_kib'], 12100)
        self.assertEqual(summary['memory_before'], dict(rss_kib=5204, hwm_kib=5300))
        self.assertEqual(summary['memory_after'], dict(rss_kib=11800, hwm_kib=11900))

    def test_boundary_observations_can_supply_the_peak(self):
        for start, end in [(200, 150), (150, 200)]:
            summary = memory_summary(dict(rss_kib=100, peak_kib=start),
                                     [dict(rss_kib=100, hwm_kib=100)],
                                     dict(rss_kib=100, peak_kib=end))
            self.assertEqual(summary['peak_kib'], 200)

    def test_same_read_must_be_consistent(self):
        for rss, hwm in [(0, 100), (True, 100), (100, 99), (1, True), (100, 100.0)]:
            with self.subTest(rss=rss, hwm=hwm), self.assertRaisesRegex(ValueError, 'memory sample'):
                memory_sample(dict(rss_kib=rss, peak_kib=hwm))
