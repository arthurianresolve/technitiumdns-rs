"""Check the MI-074 diagnostic offline, without building or sending packets."""

from collections import Counter
import csv
from contextlib import redirect_stdout
from io import StringIO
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
            self.assertEqual(ratios[str(version)]['mimalloc-lto'], 0.9)
        with self.assertRaises(ValueError):
            doh.summarize(rows[:-1])
        with patch.dict(rows[0], version=3), self.assertRaisesRegex(ValueError, 'schedule'):
            doh.summarize(rows)
        rows[-1]['transfer_us'].pop()
        with self.assertRaisesRegex(ValueError, 'timings'):
            doh.summarize(rows)

    def test_persistent_doh_report_check_binds_source_samples_and_summary(self):
        rows = [dict(pair=i, version=v, actor=a,
                     transfer_us=[100 if a == 'stock' else 90] * doh.COUNT,
                     verified_replies=doh.COUNT,
                     upstream_queries=dict.fromkeys(doh.NAMES, 1), upstream_errors=[])
                for i, v, a in doh.schedule()]
        report = dict(
            schema=1, case='S15-IO-001', target_credit=0, build={},
            drivers=doh.drivers(), curl='curl 8.0 test',
            host={'process_affinity': [2]}, daemon_cpu=3, generator_cpu=2,
            started_at_utc='2027-01-02T10:00:00+00:00',
            finished_at_utc='2027-01-02T10:01:00+00:00', rows=rows,
            paired_elapsed_ratios=doh.summarize(rows))
        with patch.object(doh, 'verify_build') as verify_build:
            self.assertEqual(doh.validate(report, Path('unused')), report['paired_elapsed_ratios'])
            verify_build.assert_called_once_with(Path('unused'), {})
            for mutate, error in (
                (lambda value: value['drivers'].__setitem__('allocator_doh.py', '0' * 64),
                 'driver set changed'),
                (lambda value: value.__setitem__('paired_elapsed_ratios', {}), 'summary differs'),
                (lambda value: value['rows'][0].__setitem__('verified_replies', 1),
                 'correctness or peer accounting'),
                (lambda value: value.__setitem__('finished_at_utc', '2027-01-02T09:00:00+00:00'),
                 'timestamps are unordered')):
                changed = json.loads(json.dumps(report))
                mutate(changed)
                with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                    doh.validate(changed, Path('unused'))

    def test_persistent_doh_cli_check_avoids_capture(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / 'build'
            output = Path(folder) / 'doh.json'
            source.mkdir()
            output.write_text('{}\n')
            with patch.object(doh, 'validate', return_value={'2': {}}) as validate, \
                    patch.object(doh, 'capture') as capture, redirect_stdout(StringIO()):
                doh.main([str(source), str(output), '--check'])
            validate.assert_called_once_with({}, source)
            capture.assert_not_called()

    def test_persistent_doh_publication_does_not_replace_reports(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / 'doh.json'
            doh.publish(output, {'complete': True})
            self.assertEqual(json.loads(output.read_text()), {'complete': True})
            self.assertEqual({path.name for path in Path(folder).iterdir()}, {'doh.json'})
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            with self.assertRaisesRegex(ValueError, 'refusing to overwrite'):
                doh.publish(output, {'complete': False})
            self.assertEqual(json.loads(output.read_text()), {'complete': True})

    def test_persistent_doh_capture_requires_private_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with patch.object(bench.builds, 'ROOT', root):
                with self.assertRaisesRegex(ValueError, 'ignored .reference'):
                    doh.require_private_output(root / 'doh.json')
                private = root / '.reference'
                private.mkdir()
                doh.require_private_output(private / 'doh.json')

    def test_persistent_doh_capture_publishes_checkable_complete_schedule(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'build'
            private = root / '.reference'
            source.mkdir()
            private.mkdir()
            (source / 'builds.json').write_text('{}\n')
            output = private / 'doh.json'
            observation = dict(
                transfer_us=[100] * doh.COUNT, verified_replies=doh.COUNT,
                upstream_queries=dict.fromkeys(doh.NAMES, 1), upstream_errors=[])
            with patch.object(bench.builds, 'ROOT', root), \
                    patch.object(doh.trial, 'require_loopback'), \
                    patch.object(doh.os, 'sched_getaffinity', return_value={2, 3}), \
                    patch.object(doh.os, 'sched_setaffinity'), \
                    patch.object(doh, 'verify_build'), \
                    patch.object(doh.subprocess, 'check_output', return_value='curl 8.0 test'), \
                    patch.object(doh.trial.record_environment, 'host_environment',
                                 return_value={'process_affinity': [2]}), \
                    patch.object(doh, 'certificate', return_value=(root / 'cert', root / 'key')), \
                    patch.object(doh, 'run', return_value=observation) as run, \
                    redirect_stdout(StringIO()):
                doh.capture(source, output)
                doh.main([str(source), str(output), '--check'])
            self.assertEqual(run.call_count, doh.PAIRS * 2 * len(doh.ACTORS))
            report = json.loads(output.read_text())
            self.assertEqual(len(report['rows']), 144)
            self.assertEqual(sum(row['verified_replies'] for row in report['rows']), 36864)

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
