"""Refuse incomplete runs and loss hidden at either end of the UDP path."""

from copy import deepcopy
import unittest

from verify_udp_shards import reports, summarize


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
