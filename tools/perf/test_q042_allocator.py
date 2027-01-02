"""Check the MI-074 diagnostic offline, without building or sending packets."""

from collections import Counter
import csv
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / 'q042'))
import allocator_trial as bench
import allocator_doh as doh


class AllocatorTrial(unittest.TestCase):
    def test_published_packet_counts_and_loss_screen(self):
        evidence = Path(__file__).resolve().parents[2] / 'evidence/s15/allocator-lto-d4377384'

        def table(name):
            with (evidence / name).open() as source:
                return list(csv.DictReader(source))

        counts = table('counts.csv')
        phases = bench.idle_trial.PHASES
        self.assertEqual([(int(r['series']), r['phase']) for r in counts],
                         [(s, name) for s in (1, 2) for name in phases])
        for row in counts:
            rounds, width = phases[row['phase']]
            offered = rounds * width * 216
            self.assertEqual(int(row['offered']), offered)
            self.assertEqual(int(row['observer']), 0)
            self.assertEqual(sum(int(row[k]) for k in ('matched', 'listener', 'admission')), offered)
            if row['phase'] not in ('saturation', 'overload'):
                self.assertEqual(int(row['matched']), offered)

        def key(row):
            return (int(row['series']), row['profile'], row['candidate'], row['baseline'])

        losses = table('losses.csv')
        ratios = table('contrasts.csv')
        self.assertCountEqual([key(r) for r in ratios],
                              [(s, p, a, b) for s in (1, 2) for p in bench.trial.PROFILES
                               for i, a in enumerate(bench.ACTORS) for b in bench.ACTORS[:i]])
        for row in ratios:
            blocks = {r['block'] for r in losses if key(r) == key(row)}
            self.assertEqual(len(blocks), int(row['worse_pairs']))
            if blocks:
                self.assertEqual(row['screen_pass'], '0')

    def test_persistent_doh_comparison_requires_every_transfer(self):
        rows = [dict(pair=i, version=v, actor=a, transfer_us=[100 if a == 'stock' else 90] * doh.COUNT)
                for i, v, a in doh.schedule()]
        ratios = doh.summarize(rows)
        self.assertEqual(len(rows), 144)
        for version in (2, 3):
            self.assertEqual(ratios[version]['mimalloc-lto'], 0.9)
        with self.assertRaises(ValueError):
            doh.summarize(rows[:-1])
        with patch.dict(rows[0], version=3), self.assertRaisesRegex(ValueError, 'schedule'):
            doh.summarize(rows)
        rows[-1]['transfer_us'].pop()
        with self.assertRaisesRegex(ValueError, 'timings'):
            doh.summarize(rows)

    def test_interleaving_and_order(self):
        for series in (0, 1):
            order = list(bench.schedule(series))
            self.assertEqual(len(order), 216)
            for profile in bench.trial.PROFILES:
                sequence = [a for _, p, a in order if p == profile]
                for pos in range(6):
                    self.assertEqual(Counter(sequence[pos::6]), dict.fromkeys(bench.ACTORS, 2))
                for start in range(0, 72, 12):
                    self.assertEqual(sequence[start:start+6], sequence[start+6:start+12][::-1])
            for offset in range(3):
                self.assertEqual(Counter(p for _, p, _ in order[6*offset::18]),
                                 dict.fromkeys(bench.trial.PROFILES, 4))

    def test_recipes_and_binaries_are_bound(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(bench.builds, 'runtime_inputs', return_value={}):
            source = Path(folder)
            build = dict(source={}, builder=bench.sha(Path(bench.builds.__file__)), rustc='rustc 1.99.1 test',
                         cargo='cargo 1.99.1 test', incremental=False, builds={})
            for name in bench.ACTORS:
                path = source / name
                path.write_bytes(name.encode())
                build['builds'][name] = dict(sha256=bench.sha(path), size_bytes=len(name),
                                             command=bench.builds.command(name))
            bench.verify_build(source, build)
            with patch.dict(build['builds']['stock'], command=bench.builds.command('mimalloc')), \
                    self.assertRaisesRegex(ValueError, 'stock recipe'):
                bench.verify_build(source, build)
            (source / 'no-thp').write_bytes(b'tamper')
            with self.assertRaisesRegex(ValueError, 'no-thp recipe'):
                bench.verify_build(source, build)

    def test_missing_ingress_and_invalid_samples(self):
        with self.assertRaises(ValueError):
            bench.ingress_summary(0, [])
        path = Path(__file__).resolve().parents[2] / 'evidence/s15/udp-turn-f0aedd8d/run-0.json'
        row = json.loads(path.read_bytes())['runs'][0]
        with self.assertRaisesRegex(ValueError, 'huge page'):
            bench.validate(row)
        for point in row['memory_kib'].values():
            point['AnonHugePages'] = 0
        bench.validate(row)
        with patch.dict(row['memory_kib']['idle'], AnonHugePages=2**40), self.assertRaises(ValueError):
            bench.validate(row)
        with patch.dict(row['samples']['low'], matched=511), self.assertRaises(ValueError):
            bench.validate(row)
