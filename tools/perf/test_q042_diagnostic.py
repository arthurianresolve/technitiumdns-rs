"""Mutation checks for admission, peer accounting and the Q027 two-cache replay."""

import copy
import json
from pathlib import Path
import sys
import shutil
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / 'q042'))
from verify_performance_campaign import REPLAYS, verify_series, verify_controls
import overlay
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

    def test_per_phase_accounting_cannot_be_balanced_across_runs(self):
        for change in ('replies', 'peer', 'order', 'failure', 'time', 'rss', 'credit', 'host', 'binary'):
            data = copy.deepcopy(self.archive)
            runs = data['diagnostic']['runs']
            samples = runs[10]['samples']
            if change == 'replies':
                samples['single'][1] += 1
                samples['distributed'][1] -= 1
            elif change == 'peer':
                samples['warm'][2] = 1
            elif change == 'order':
                runs[0], runs[1] = runs[1], runs[0]
            elif change == 'failure':
                samples['recovery'][1] = True
            elif change == 'time':
                samples['cold'][4] = samples['cold'][6] + 1
            elif change == 'rss':
                samples['mixed'][-1] = 0
            elif change == 'credit':
                data['manifest']['target_credit'] = False
            elif change == 'host':
                data['environment']['source']['dirty']['clean'] = False
            else:
                data['manifest']['binaries']['stock'] = '0' * 64
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify_series(data)

    def test_ignored_cargo_configuration_blocks_overlay_build(self):
        with patch.object(overlay.subprocess, 'check_output', side_effect=[b'', b'.cargo/config.toml']):
            with self.assertRaisesRegex(ValueError, 'Cargo configuration'):
                overlay.clean_commit()

    def test_overlay_receipt_covers_every_injection_site(self):
        with tempfile.TemporaryDirectory() as work:
            source = Path(work)
            for name in (*overlay.INPUTS, 'Cargo.lock'):
                (source / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(overlay.ROOT / name, source / name)
            overlay.install(source)
            binary = source / 'synthetic'
            binary.write_bytes(b'fixture')
            receipt = overlay.receipt(source, binary)
            overlay.verify_receipt(receipt, binary)
            for key in (*receipt['sources'], 'commit', 'binary', 'patcher', 'lock'):
                changed = copy.deepcopy(receipt)
                target = changed['sources'] if key in receipt['sources'] else changed
                target[key] = '0' * len(target[key])
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'overlay identity'):
                    overlay.verify_receipt(changed, binary)

    def test_all_replays_match_the_managed_host_and_scoped_observations(self):
        for commit in REPLAYS:
            folder = report.ROOT / f'evidence/s15/q042-{commit[:8]}'
            summary = json.loads((folder / 'summary.json').read_bytes())
            controls = json.loads((folder / 'controls.json').read_bytes())
            held = [json.loads((folder / f'held-{r}.json').read_bytes()) for r in 'ab']
            for record in held:
                downstream.validate(record)
            for series in summary['referral']:
                for row, (actor, ttl) in zip(series['profiles'], report.REFERRALS, strict=True):
                    referral.validate(row, actor, ttl)
            verify_controls(summary, controls, held)
            for field in ('stock', 'original', 'managed'):
                changed = copy.deepcopy(held)
                for record in changed:
                    record['digests'][field] = '0' * 64
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'recovery controls'):
                    verify_controls(summary, controls, changed)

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
