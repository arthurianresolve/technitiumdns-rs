"""The UDP gate must use every matched trio, including losses and failed replications."""

import json
import unittest

from test_udp_history import use_adapter_archive
from verify_udp_waitone import TRIALS, ROOT, combined, original, polling, summarize, validate


def setUpModule():
    use_adapter_archive()


class DedicatedReceiver(unittest.TestCase):
    def record(self, trial, index):
        path = ROOT/'evidence/s03'/f'{trial.WORK.name}-evaluation'/f'run-{index}.json'
        return json.loads(path.read_bytes())

    def test_schedule_balance_and_pairing(self):
        for trial in TRIALS:
            for index in (0, 1):
                order = list(trial.schedule(index))
                self.assertEqual(len(order), 72)
                for start in range(0, 72, 6):
                    trio = order[start:start+3]
                    self.assertEqual(len(set(trio)), 3)
                    self.assertEqual(trio[::-1], order[start+3:start+6])
                for column in range(3):
                    self.assertEqual([order[column::3].count(mode) for mode in set(order)], [8]*3)

    def test_preserve_p99_failure_even_when_throughput_cpu_and_loss_pass(self):
        result = summarize(self.record(original, 3), 3, original)['waitone']['vs_copy']
        self.assertGreater(result['low_p99'], 1.05)
        self.assertGreaterEqual(result['throughput'], 1.05)
        self.assertLessEqual(result['cpu'], 1.05)
        self.assertEqual(result['worst_extra_loss'], 0)
        self.assertFalse(result['passed'])

    def test_queue_comparisons_keep_independent_loss_decisions(self):
        result = summarize(self.record(combined, 1), 1, combined)['poll']
        self.assertTrue(result['vs_copy']['passed'])
        self.assertFalse(result['vs_double-copy']['passed'])
        self.assertEqual(result['vs_double-copy']['worst_extra_loss'], 366)
        self.assertEqual(result['vs_double-copy']['extra_loss_pairs'], 1)

    def test_poll_misses_cannot_carry_datagrams(self):
        record = self.record(polling, 0)
        counts = next(r['counters'] for r in record['samples'] if r['policy'] == 'poll')
        counts['polls'] = counts['calls'] - 1
        counts['hits'] = 1
        with self.assertRaisesRegex(ValueError, 'singleton'):
            validate(record, 0, polling)

    def test_client_loss_cannot_be_charged_to_listener(self):
        record = self.record(original, 0)
        drops = record['samples'][66]['drops']['overload']
        self.assertEqual(sum(drops[1:]), 93)
        drops[0] += drops[1]
        drops[1] = 0
        with self.assertRaisesRegex(ValueError, 'kernel loss'):
            validate(record, 0, original)
