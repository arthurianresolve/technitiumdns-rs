"""Verify ordinary-socket reuse records and the packet-size controls."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / 'q042'))
from reuse_report import ACTORS, PROFILES, schedule, summarize, workloads
from reuse_trim import summarize as summarize_trim


EVIDENCE = Path(__file__).resolve().parents[2] / 'evidence/s15/udp-burst-a5468c69'
CAPTURES = {
    'reuse': (
        '3d908f3d8572a228e4ad9c0078dc0b5e91242768a2d53984d74917c6d08d4070',
        '95e79a2a9e181c02b66bacb5f6841e8d31d17c973d8ba285c614f5605f7c93a9',
    ),
    'trim': (
        '1473ac38ad86077456508fcd8d3da5f45c1b629cd5483e6d39ba0da9bf0e1f13',
        '38f56bc5bca63541ca1fc60089769c442ca22aa6952e660ce89a2b9bd10c2fe4',
    ),
}


class ReuseEvidence(unittest.TestCase):
    def test_archived_series_share_stock_and_reproduce_every_comparison(self):
        baseline = json.loads((EVIDENCE / 'run-0.json').read_bytes())
        common = None
        for kind, digests in CAPTURES.items():
            for index, digest in enumerate(digests):
                with self.subTest(kind=kind, index=index):
                    data = (EVIDENCE / f'{kind}-{index}.json').read_bytes()
                    self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
                    record = json.loads(data)
                    self.assertEqual(record['series'], index)
                    identity = [record[k] for k in ('build', 'inputs', 'cpus')]
                    if common is None:
                        common = identity
                    self.assertEqual(identity, common)
                    self.assertEqual(record['build']['actors']['stock']['binary'],
                                     baseline['build']['binaries']['stock'])
                    self.assertEqual(record['inputs']['workloads']['mixed'], baseline['workload'])
                    report = summarize if kind == 'reuse' else summarize_trim
                    summary = EVIDENCE / f'{kind}-summary-{index}.json'
                    self.assertEqual(report(record), json.loads(summary.read_bytes()))

    def test_sizes_change_without_changing_answers_or_ids(self):
        mixed, short, padded = workloads().values()
        self.assertEqual(len(mixed), 25408)
        for i, (m, s, p) in enumerate(zip(mixed, short, padded, strict=True)):
            self.assertEqual((len(s[0]), len(p[0])), (49, 1232))
            self.assertEqual(m, (s, p)[(i + i // 64) % 2])
            self.assertEqual(s[1], p[1])
            for wire in (*s, *p):
                self.assertEqual(int.from_bytes(wire[:2], 'big'), i)

    def test_every_build_occupies_each_position_three_times_per_profile(self):
        for series in (0, 1):
            for name in PROFILES:
                order = [actor for _, profile, actor in schedule(series) if profile == name]
                for position in range(len(ACTORS)):
                    self.assertEqual(Counter(order[position::4]), dict.fromkeys(ACTORS, 3))

    def test_wrong_profile_and_repeated_build_are_rejected(self):
        record = json.loads((EVIDENCE / 'reuse-0.json').read_bytes())
        record['runs'][0]['profile'] = 'padded'
        with self.assertRaisesRegex(ValueError, 'block order'):
            summarize(record)
        builds = record['build']['actors']
        builds['handoff']['binary'] = builds['stock']['binary']
        with self.assertRaisesRegex(ValueError, 'repeated binary'):
            summarize(record)

    def test_page_fault_counts_must_be_present_even_when_zero(self):
        record = json.loads((EVIDENCE / 'trim-0.json').read_bytes())
        row = next(r for r in record['runs'] if r['actor'] == 'stock-trim')
        self.assertEqual(row['faults'].pop('saturation'), [0, 0])
        with self.assertRaisesRegex(ValueError, 'page fault'):
            summarize_trim(record)
