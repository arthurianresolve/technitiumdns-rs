"""Refuse incomplete runs and loss hidden at either end of the UDP path."""

from copy import deepcopy
import json
import unittest

from test_udp_history import use_adapter_archive
from verify_udp_shards import (COMPACT_FOLDER, COMPACT_HASHES, GROUPED64_FOLDER, GROUPED64_HASHES,
                               pressure_summary, reports, summarize)


def setUpModule():
    use_adapter_archive()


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
            result = summarize(record, run, candidate='compact')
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
                    summarize(record, 0, candidate='compact')


class EqualCapacityEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = list(reports(GROUPED64_FOLDER, GROUPED64_HASHES))

    def test_matched_controls_and_separate_burst_counts(self):
        for run, record in enumerate(self.records):
            result = summarize(record, run, candidate='grouped64')
            self.assertEqual(result['grouped64']['median_copied_bytes'], 0)
            self.assertEqual(set(result['stalled']), {'mixed', 'padded'})
            for control in ('shards', 'compact'):
                self.assertIn('grouped64_vs_'+control, result)
            for name in ('shards', 'compact', 'grouped64'):
                for padded, profile in enumerate(('mixed', 'padded')):
                    rows = [r for r in record['stalled'] if r['policy'] == name and r['padded'] == padded]
                    self.assertEqual(len(rows), 6)
                    for stage in ('listener', 'client'):
                        self.assertEqual(result['stalled'][profile][name][stage+'_loss'],
                                         sum(row[stage] for row in rows))

    def test_stalled_workload_and_timed_control_cannot_be_substituted(self):
        for change in (
                lambda r, s: r['stalled'].pop(),
                lambda r, s: r['stalled'][0].update(padded=0),
                lambda r, s: r['stalled'][18].update(padded=False),
                lambda r, s: r['stalled'][0].update(policy='compact'),
                lambda r, s: r['stalled'][0].update(client=False),
                lambda r, s: r['stalled'][0].update(listener=8192, client=1),
                lambda r, s: s['listeners']['overload'].__delitem__(slice(48, 64)),
                lambda r, s: s['counters'].update(rx63=0),
                lambda r, s: s.update(policy='compact')):
            with self.subTest(line=change.__code__.co_firstlineno):
                record = deepcopy(self.records[0])
                change(record, next(row for row in record['samples'] if row['policy'] == 'grouped64'))
                with self.assertRaises(ValueError):
                    summarize(record, 0, candidate='grouped64')


class QueuePressure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((GROUPED64_FOLDER/'pressure.json').read_bytes())

    def test_loss_is_local_to_saturated_sockets(self):
        totals = pressure_summary(self.record)
        self.assertEqual(totals['compact', 7, 'listener'], dict(lost=294, full_with_loss=41, peak=185))
        self.assertEqual(totals['grouped64', 1, 'client'], dict(lost=39162, full_with_loss=54, peak=185))
        for stage in ('listener', 'client'):
            self.assertEqual(totals['grouped64', 7, stage]['lost'], 0)

    def test_moving_a_drop_to_a_nonfull_socket_preserves_totals_but_fails(self):
        record = deepcopy(self.record)
        cells = record['bursts'][0]['listeners']
        next(cell for cell in cells if cell[1])[1] -= 1
        min(cells)[1] += 1
        with self.assertRaisesRegex(ValueError, 'below capacity'):
            pressure_summary(record)

    def test_partial_or_misattributed_pressure_trace_is_rejected(self):
        for change in (
                lambda r: r['bursts'].pop(),
                lambda r: r.update(charge=True),
                lambda r: r['bursts'][0]['stopped'].update(RcvbufErrors=0),
                lambda r: r['bursts'][0]['listeners'].pop(),
                lambda r: r['bursts'][1]['clients'][0].__setitem__(0, 0),
                lambda r: r['bursts'][2].update(client=0),
                lambda r: r['bursts'][2].update(ports=True)):
            with self.subTest(line=change.__code__.co_firstlineno):
                record = deepcopy(self.record)
                change(record)
                with self.assertRaises(ValueError):
                    pressure_summary(record)
