"""Refuse incomplete runs and loss hidden at either end of the UDP path."""

from copy import deepcopy
import unittest

from verify_udp_shards import COMPACT_FOLDER, COMPACT_HASHES, reports, summarize


class ShardEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = list(reports())

    def test_both_observers_and_both_schedules(self):
        for run, record in enumerate(self.records):
            result = summarize(record, run)
            self.assertFalse(result['shards_vs_poll']['passed'])
            self.assertFalse(result['shards_vs_double-copy']['passed'])
            self.assertFalse(any(result['shards']['listener_loss'].values()))
            self.assertEqual(result['shards']['client_loss']['overload'], 9839 if run == 1 else 0)

    def test_tampering(self):
        for change in (
                lambda r, s: r['samples'].pop(),
                lambda r, s: r.update(commit='0'*40),
                lambda r, s: r.update(production_approved=True),
                lambda r, s: r['rule'].update(paired_median_saturation_min=1),
                lambda r, s: s['listeners']['overload'].pop(),
                lambda r, s: s['listeners']['saturation'].__setitem__(1, False),
                lambda r, s: s['counters'].update(rx0=0),
                lambda r, s: s['counters'].update(hits=True),
                lambda r, s: s['overload_ports'].pop(),
                lambda r, s: s['overload_ports'].__setitem__(54, 1),
                lambda r, s: s['profiles']['overload'].update(duplicate=1),
                lambda r, s: s['deltas'].update(InErrors=1)):
            with self.subTest(change=change):
                record = deepcopy(self.records[2])
                change(record, record['samples'][0])
                with self.assertRaises(ValueError):
                    summarize(record, 2)

    def test_client_loss_cannot_be_relabelled_as_listener_loss(self):
        record = deepcopy(self.records[1])
        sample = next(s for s in record['samples'] if s['policy'] == 'shards' and s['drops']['overload'][1])
        sample['drops']['overload'][1] -= 1
        sample['drops']['overload'][0] += 1
        sample['listeners']['overload'][0] += 1
        with self.assertRaisesRegex(ValueError, 'kernel loss differs'):
            summarize(record, 1)


class GroupedEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = list(reports(COMPACT_FOLDER, COMPACT_HASHES))

    def test_grouped_comparisons_include_all_controls_and_queues(self):
        for run, record in enumerate(self.records):
            result = summarize(record, run, grouped=True)
            self.assertFalse(any(result['compact']['listener_loss'].values()))
            self.assertFalse(any(result['compact']['client_loss'].values()))
            self.assertEqual(result['compact']['median_copied_bytes'], 0)
            self.assertLess(result['compact']['median_send_attempts'], result['shards']['median_send_attempts'])
            for control in ('shards', 'double-copy'):
                self.assertEqual(result['compact_vs_'+control]['extra_loss_pairs'], 0)

    def test_invalid_batch_measurements_are_rejected(self):
        for change in (
                lambda row: row['counters'].update(rounds=0),
                lambda row: row['counters'].update(max_read=True),
                lambda row: row['counters'].update(max_read=17),
                lambda row: row['counters'].update(max_send=1),
                lambda row: row['counters'].update(copied_bytes=1),
                lambda row: row['counters'].update(rx47=0),
                lambda row: row['listeners']['saturation'].pop(),
                lambda row: row['overload_ports'].pop(),
                lambda row: row['profiles']['overload'].update(bad=1),
                lambda row: row.update(variant=['recvmmsg', 'reuse'])):
            with self.subTest(line=change.__code__.co_firstlineno):
                record = deepcopy(self.records[0])
                change(next(row for row in record['samples'] if row['policy'] == 'compact'))
                with self.assertRaises(ValueError):
                    summarize(record, 0, grouped=True)
