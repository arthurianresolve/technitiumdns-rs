"""Recheck ready-burst accounting, including failures hidden by aggregate gains."""

import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / 'q042'))
from burst_report import compare, summarize, validate_run


EVIDENCE = Path(__file__).resolve().parents[2] / 'evidence/s15/udp-burst-a5468c69'
CAPTURES = (
    '124676de81e5c9ee5dd9174bed13de6539bd8c2632f260f803fce9b24323e8c3',
    '4f156fd60698ca8472e3e72dc4692366ce89dc493daf3ef529742c0e34f51c45',
)


class BurstEvidence(unittest.TestCase):
    def test_recorded_series(self):
        baseline = None
        for index, digest in enumerate(CAPTURES):
            with self.subTest(index=index):
                data = (EVIDENCE / f'run-{index}.json').read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
                capture = json.loads(data)
                identity = [capture[key] for key in ('build', 'sources', 'workload', 'rustc', 'cpus')]
                if baseline is None:
                    baseline = identity
                self.assertEqual(identity, baseline)
                summary = summarize(capture)
                self.assertEqual(summary, json.loads((EVIDENCE / f'summary-{index}.json').read_bytes()))

    def test_a_single_extra_drop_fails_despite_faster_and_more_complete_delivery(self):
        def row(matched, elapsed, cost=100):
            return dict(samples={name: dict(matched=matched if name == 'overload' else 64,
                                            elapsed_ns=elapsed, p99_ns=cost, cpu_ns=cost)
                                 for name in ('warm', 'low', 'saturation', 'overload', 'recovery')})
        baseline = [row(100, 105)] * 12
        candidate = [row(200, 100, 105)] * 12
        self.assertTrue(compare(baseline, candidate)['local_pass'])
        for key in ('cpu_ns', 'p99_ns'):
            slower = row(200, 100, 105)
            slower['samples']['low'][key] = 106
            self.assertFalse(compare(baseline, [slower] * 12)['local_pass'])
        self.assertFalse(compare(baseline, [row(200, 101)] * 12)['local_pass'])
        candidate[7] = row(99, 100)
        result = compare(baseline, candidate)
        self.assertFalse(result['local_pass'])
        self.assertEqual(result['extra_loss'], [[7, 'overload', 1]])

    def test_observer_loss_and_unattributed_admission_denials_are_rejected(self):
        capture = json.loads((EVIDENCE / 'run-0.json').read_bytes())
        grouped = next(r for r in capture['runs'] if r['udp'].get('global_limit', 0))
        invalid = copy.deepcopy(grouped)
        invalid['samples']['overload']['listener'] -= 1
        invalid['samples']['overload']['observer'] += 1
        with self.assertRaisesRegex(ValueError, 'socket accounting'):
            validate_run(invalid)
        grouped['udp']['global_limit'] += 1
        with self.assertRaisesRegex(ValueError, 'daemon accounting'):
            validate_run(grouped)

    def test_incomplete_or_reordered_capture_cannot_supply_a_comparison(self):
        capture = json.loads((EVIDENCE / 'run-0.json').read_bytes())
        capture['runs'].pop()
        with self.assertRaises(ValueError):
            summarize(capture)
        capture['runs'].reverse()
        with self.assertRaisesRegex(ValueError, 'wrong run order'):
            summarize(capture)
