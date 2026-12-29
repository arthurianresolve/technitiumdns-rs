"""Verify that the ready-burst latency check survives the longer idle comparison."""

import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / 'q042'))
import first_poll_sizes
import first_poll_trial
from idle_report import paired, summarize, validate
from idle_trial import IDLE_NS, MODES, PHASES, schedule, traffic


EVIDENCE = Path(__file__).resolve().parents[2] / 'evidence/s15/udp-burst-a5468c69'
CAPTURES = {
    'idle': (
        '180e96fcd1864e9d39084d897425e770b8b11f37830f80840dc21088e061bad6',
        '7601c57fe39f4d40526045fdfac8ca079cc19ff08704005adf4463333ca86fc2',
    ),
    'first': (
        'c20aa7c5f17a6b0404dc292414a0bea7837650dbc187140d8a598baf34e804e4',
        '32ba53bb778b12308872a6249cbe94fba274f4076540d9775483f1eeb3a8e519',
    ),
    'short': (
        '7a73c7571d5a4dbb94f95dba4aa413d0ebfd8fef6de3391347f9bd5f956f8235',
        '2a4dd986fbf90e7d5186607f5ed189072734d8696963dcf82a570d1088b4c316',
    ),
    'padded': (
        'a7c5f727914fa6fa5dfaf8e88aac4cf34609935ac8619ea5436fc41bc68f51c8',
        '749f701f16c0770988a40e67cdf8e31a4670af32e72f3b94dde99b340cebef89',
    ),
}


class IdleEvidence(unittest.TestCase):
    def test_original_builds_and_all_paired_results(self):
        baseline = json.loads((EVIDENCE / 'reuse-0.json').read_bytes())
        common = {}
        for kind, digests in CAPTURES.items():
            for index, digest in enumerate(digests):
                with self.subTest(kind=kind, index=index):
                    data = (EVIDENCE / f'{kind}-{index}.json').read_bytes()
                    self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
                    record = json.loads(data)
                    self.assertEqual(record['series'], index)
                    self.assertEqual(record['workload']['previous'], baseline['inputs'])
                    self.assertEqual(record['cpus'], baseline['cpus'])
                    self.assertEqual(record['libc'], 'glibc 2.41')
                    build = record['build']
                    self.assertEqual(build['lock'], baseline['build']['lock'])
                    for actor in ('stock', 'copy-pool'):
                        self.assertEqual(build['actors'][actor], baseline['build']['actors'][actor])
                    family = 'idle' if kind == 'idle' else 'first'
                    self.assertEqual(build, common.setdefault(family, build))
                    if kind in first_poll_sizes.PROFILES:
                        self.assertEqual(record['workload']['profile'], kind)
                        report = first_poll_sizes.summarize
                    else:
                        report = summarize if kind == 'idle' else first_poll_trial.summarize
                    expected = EVIDENCE / f'{kind}-summary-{index}.json'
                    self.assertEqual(report(record), json.loads(expected.read_bytes()))

    def test_primary_and_after_idle_limits_are_independent(self):
        def row(cost):
            return dict(memory_kib={'idle': {'Anonymous': 1024}},
                        samples={name: dict(matched=64, elapsed_ns=cost, cpu_ns=100, p99_ns=100)
                                 for name in PHASES})

        base = [row(105) for _ in range(12)]
        for metric in ('cpu_ns', 'p99_ns'):
            for first, later in ((105, 105), (106, 90), (90, 106)):
                candidate = [row(100) for _ in range(12)]
                for sample in candidate:
                    sample['samples']['low'][metric] = first
                    sample['samples']['after_idle'][metric] = later
                result = paired(base, candidate)
                self.assertEqual(result['local_pass'], first <= 105)
                self.assertEqual(result['after_idle'][metric]['within_limit'], later <= 105)

        candidate = [row(100) for _ in range(12)]
        candidate[-1]['samples']['overload']['matched'] -= 1
        result = paired(base, candidate)
        self.assertFalse(result['local_pass'])
        self.assertEqual(result['extra_loss'], [[11, 'overload', 1]])

    def test_balanced_reversed_blocks(self):
        for plan, actors in ((schedule, MODES), (first_poll_trial.schedule, first_poll_trial.ACTORS)):
            for series in (0, 1):
                order = list(plan(series))
                self.assertEqual(len(order), 12 * len(actors))
                for pair in range(0, 12, 2):
                    direct = [mode for p, mode in order if p == pair]
                    reverse = [mode for p, mode in order if p == pair + 1]
                    self.assertCountEqual(direct, actors)
                    self.assertEqual(direct[::-1], reverse)

    def test_append_only_workload(self):
        wires, identity = traffic()
        prior = json.loads((EVIDENCE / 'reuse-0.json').read_bytes())
        self.assertEqual(identity['previous'], prior['inputs'])
        self.assertEqual(len(wires), 25408 + 4096)
        self.assertEqual(len({q[:2] for q, _ in wires}), len(wires))
        self.assertTrue(all(q[:2] == reply[:2] for q, reply in wires))
        for profile, length in (('short', 49), ('padded', 1232)):
            fixed, _ = first_poll_sizes.fixed_size(profile)
            self.assertEqual({len(q) for q, _ in fixed}, {length})
            self.assertEqual([(q[:2], reply) for q, reply in fixed],
                             [(q[:2], reply) for q, reply in wires])

    def test_wrong_dispatch_and_unobserved_replies_are_rejected(self):
        record = json.loads((EVIDENCE / 'first-0.json').read_bytes())
        record['runs'][0]['samples']['after_idle']['matched'] -= 1
        with self.assertRaisesRegex(ValueError, 'lost control reply'):
            first_poll_trial.summarize(record)
        inputs = record['build']['actors']['first']['inputs']
        inputs[first_poll_trial.DISPATCH] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'first poll build differs'):
            first_poll_trial.summarize(record)

    def test_short_idle_and_missing_memory_are_rejected(self):
        row = json.loads((EVIDENCE / 'idle-0.json').read_bytes())['runs'][0]
        row['idle_ns'] = IDLE_NS - 1
        with self.assertRaisesRegex(ValueError, 'short idle'):
            validate(row)
        row['idle_ns'] = IDLE_NS
        del row['memory_kib']['idle']
        with self.assertRaisesRegex(ValueError, 'memory observation'):
            validate(row)
