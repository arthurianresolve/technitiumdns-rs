"""Mutation checks for admission, peer accounting and the Q027 two-cache replay."""

import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / 'q042'))
import downstream
import referral
import report


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        path = report.ROOT / 'evidence/s15/q042-fd337d68/summary.json'
        self.archive = json.loads(path.read_bytes())

    def test_scoped_replays_and_control_mutations(self):
        for replay in self.archive['referral']:
            for row, (actor, ttl) in zip(replay['profiles'], [
                    ('technitium', 30), ('stock', 30), ('stock', 0), ('stock', 7), ('stock', 86400)], strict=True):
                referral.validate(row, actor, ttl)
                for section, index, key, value in [
                        ('rows', 1, 'subnet', 100), ('rows', 2, 'options', []),
                        ('rows', 3, 'peer', False), ('rows', 4, 'address', '192.0.2.9'),
                        ('downstream', 1, 'address', '192.0.2.2'), ('downstream', 1, 'ttl', -1)]:
                    if not row[section]:
                        continue
                    altered = copy.deepcopy(row)
                    altered[section][index][key] = value
                    with self.subTest(section=section, index=index, key=key), self.assertRaises(ValueError):
                        referral.validate(altered, actor, ttl)

    def test_recorded_admission_counts_and_order(self):
        trials = self.archive['diagnostic']
        self.assertEqual(trials['columns'], report.COLUMNS)
        for run, (index, actor) in zip(trials['runs'], report.schedule(), strict=True):
            self.assertEqual((run['index'], run['actor']), (index, actor))
            self.assertEqual(tuple(run['samples']), report.NATIVE if actor in report.VARIANTS else tuple(report.SCOPES))
            for name, sample in run['samples'].items():
                self.assertEqual(sample[:3], list(map(sum, zip(*report.expectations(name)))))
                self.assertEqual(sample[4:7], sorted(sample[4:7]))

    def test_admission_boundaries_and_partial_data(self):
        batches = [dict(offered=n, replies=min(n, 16), upstream=min(n, 16), latency_us=[5] * min(n, 16),
                        unanswered_ids=[48] if n == 17 else [], elapsed_ns=10000) for n in (15, 16, 17)]
        result = dict(batches=batches, cpu_ticks=0, peak_kib=10000)
        sample, end = report.reduce_phase('single', result, 1)
        self.assertEqual(sample, [48, 47, 47, 30000, 5, 5, 5, 0, 10000])
        self.assertEqual(end, 49)
        for key, value in [('upstream', 15), ('replies', 17), ('latency_us', []),
                           ('unanswered_ids', [31]), ('elapsed_ns', 4000), ('offered', True)]:
            altered = copy.deepcopy(result)
            altered['batches'][2][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                report.reduce_phase('single', altered, 1)
        batches.pop()
        with self.assertRaises(ValueError):
            report.reduce_phase('single', result, 1)
        with self.assertRaises(ValueError):
            report.reduce_runs([], 100)

    def test_downstream_recovery_and_mutations(self):
        for repeat in 'ab':
            path = report.ROOT / f'evidence/s15/q042-fd337d68/held-{repeat}.json'
            record = json.loads(path.read_bytes())
            downstream.validate(record)
            for index in range(len(downstream.PROFILES)):
                changed = copy.deepcopy(record)
                changed['profiles'][index]['readings'][-1]['row']['address'] = '192.0.2.1'
                with self.assertRaises(ValueError):
                    downstream.validate(changed)
            record['profiles'][0]['readings'][1]['elapsed_ms'] = 1
            with self.assertRaisesRegex(ValueError, 'observation window'):
                downstream.validate(record)

    @patch.dict('os.environ', {'TDNS_STALE_PARENT_NETNS': ''})
    def test_normal_namespace_rejected_before_startup(self):
        with self.assertRaisesRegex(ValueError, 'distinct network namespace'):
            referral.require_loopback()
