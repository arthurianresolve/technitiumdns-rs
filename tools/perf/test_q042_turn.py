"""Recheck the bounded listener experiments without running a daemon."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / 'q042'))
import slot_trial
from turn_alloc import PHASES, heap_totals
from turn_build import ACTORS, DEST, HERE, TURN, sha
from turn_trial import PROFILES, schedule, summarize, verify_build, workloads


EVIDENCE = Path(__file__).resolve().parents[2] / 'evidence/s15/udp-turn-f0aedd8d'
PREVIOUS = EVIDENCE.parent / 'udp-burst-a5468c69'
DIGESTS = {
    'allocations.json': 'd7f8dffa45140c2b7cbe378bddf2bbdc0fbd9b689856f4aa68e6736ca8389f0d',
    'run-0.json': '309c6fcb90275f48457f9de8acb17eb8fd2c9b43cd2821fbd29c0fd7ea2f89e9',
    'run-1.json': 'aa956b314edbea32eb225bd100c2a35f14423ea456e1861132406c3cde987a0f',
    'slot-allocations.json': 'b3d0d8b23bc99aaa8eedd2c6395e437cbaf3336595ca433e7dc233ac789d47a0',
    'slot-0.json': 'ceecf334a7c1322a654af842ed79c07f6dbe7b31241d55bc95a256218db104a5',
    'slot-1.json': '9e9467c061ffc99b23be99ecb1131b8c54dc89453a11934721ec1629ac9fa8c0',
}


class TurnTrial(unittest.TestCase):
    def test_interleaving_and_order(self):
        for series in (0, 1):
            order = list(schedule(series))
            self.assertEqual(len(order), 144)
            mixed = [(i, 'slot' if a == 'bounded-pool' else a) for i, p, a in order if p == 'mixed']
            self.assertEqual(list(slot_trial.schedule(series)), mixed)
            for pair in range(12):
                block = [(p, a) for i, p, a in order if i == pair]
                self.assertCountEqual(block, [(p, a) for p in PROFILES for a in ACTORS])
            for p in PROFILES:
                sequence = [a for _, profile, a in order if profile == p]
                for pos in range(4):
                    self.assertEqual(Counter(sequence[pos::4]), dict.fromkeys(ACTORS, 3))
                for start in range(0, 48, 8):
                    self.assertEqual(sequence[start:start+4], sequence[start+4:start+8][::-1])
            for offset in range(3):
                self.assertEqual(Counter(p for _, p, _ in order[4*offset::12]), dict.fromkeys(PROFILES, 4))

    def test_original_workloads(self):
        for profile, (packets, identity) in workloads().items():
            name = 'first' if profile == 'mixed' else profile
            reference = json.loads((PREVIOUS / f'{name}-0.json').read_bytes())
            self.assertEqual(len(packets), 29504)
            self.assertEqual(identity, reference['workload'])

    def test_reject_incomplete_failed_or_duplicate_heap_counters(self):
        good = 'heap total: 15,\nmalloc| 1 4 0\ncalloc| 1 5 0\nrealloc| 2 6 0\n'
        self.assertEqual(heap_totals(good), dict(calls=4, requested_bytes=15))
        for bad in (good.replace('6 0', '6 1'), good.replace('15', '14'),
                    good.replace('calloc', 'malloc'), good + good):
            with self.assertRaisesRegex(ValueError, 'heap report'):
                heap_totals(bad)

    def check_allocations(self, allocations, actors):
        self.assertEqual(allocations['observer'], 'libmemusage.so')
        self.assertEqual(allocations['target_credit'], 0)
        order = [(a, p) for a in actors for p in PHASES]
        expected = [(i, a, p) for i, sequence in enumerate((order, order[::-1])) for a, p in sequence]
        for (i, a, p), row in zip(expected, allocations['runs'], strict=True):
            self.assertEqual((row['series'], row['actor'], row['profile']), (i, a, p))
            self.assertEqual(row['replies'], 256 if p == 'primed' else 768)
            self.assertGreater(row['requested_bytes'], row['calls'])
            self.assertGreater(row['calls'], 0)

    def test_archived_samples_and_recomputed_results(self):
        allocations = json.loads((EVIDENCE / 'allocations.json').read_bytes())
        self.assertEqual(allocations['driver'], sha(HERE / 'turn_alloc.py'))
        self.check_allocations(allocations, ACTORS)
        for file, digest in DIGESTS.items():
            self.assertEqual(hashlib.sha256((EVIDENCE / file).read_bytes()).hexdigest(), digest)
        for i in (0, 1):
            record = json.loads((EVIDENCE / f'run-{i}.json').read_bytes())
            self.assertEqual(record['series'], i)
            self.assertEqual(record['build'], allocations['build'])
            self.assertEqual(record['workloads']['mixed']['extended'], allocations['workload'])
            self.assertEqual(record['libc'], allocations['libc'])
            self.assertEqual(summarize(record), json.loads((EVIDENCE / f'summary-{i}.json').read_bytes()))

    def test_slot_reuses_controls_and_mixed_workload(self):
        allocations = json.loads((EVIDENCE / 'slot-allocations.json').read_bytes())
        self.check_allocations(allocations, slot_trial.ACTORS)
        original = json.loads((EVIDENCE / 'run-0.json').read_bytes())
        self.assertEqual(allocations['build']['turn_build'], original['build'])
        self.assertEqual(allocations['workload'], original['workloads']['mixed'])
        for i in (0, 1):
            record = json.loads((EVIDENCE / f'slot-{i}.json').read_bytes())
            self.assertEqual(record['series'], i)
            for key in ('build', 'drivers', 'libc', 'rustc', 'workload', 'cpus'):
                self.assertEqual(record[key], allocations[key])
            expected = json.loads((EVIDENCE / f'slot-summary-{i}.json').read_bytes())
            self.assertEqual(slot_trial.summarize(record), expected)

    def test_slot_rejects_missing_releases_or_mismatched_controls(self):
        record = json.loads((EVIDENCE / 'slot-0.json').read_bytes())
        record['held']['slot']['released'] -= 1
        with self.assertRaisesRegex(ValueError, 'held work differs'):
            slot_trial.summarize(record)
        record['held']['slot']['released'] += 1
        record['build']['actors']['bounded']['binary'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'slot controls changed'):
            slot_trial.summarize(record)

    def test_stalled_send_in_a_timed_binary_is_rejected(self):
        build = json.loads((EVIDENCE / 'run-0.json').read_bytes())['build']
        inputs = build['actors']['bounded']['inputs']
        inputs[DEST] = build['blocked_send_fixture']
        with self.assertRaisesRegex(ValueError, 'unexpected source'):
            verify_build(build)
        inputs[DEST] = build['actors']['stock']['inputs'][DEST]
        inputs[TURN] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'unexpected source'):
            verify_build(build)
