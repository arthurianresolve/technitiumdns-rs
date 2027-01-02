"""Rehearse the two-host comparison without claiming a reservation or sending traffic."""

import copy
import json
import unittest
from unittest.mock import patch

import prepare_q042 as q
import test_prepare_q042 as deployment
import test_q042_profile as reference


class ComparativeTests(unittest.TestCase):
    save = deployment.PreflightTests.save
    seal = deployment.PreflightTests.seal
    cli = reference.ReferenceTests.cli

    def setUp(self):
        deployment.PreflightTests.setUp(self)
        settings = q.template(comparative='acceleration')
        for field in ('target_hardware', 'configuration_sha256', 'workload_sha256'):
            settings[field] = self.settings[field]
        settings['traffic_generator'].update(generator_host_id='test-generator', generator_sha256='1' * 64)
        settings['service_limits']['overload_qps'] = 10000
        reservation = self.folder / 'reservation'
        reservation.write_text('synthetic exclusive test window')
        settings['comparative'].update(reserved=True, reservation_sha256=q.recorder.digest_file(reservation))
        self.settings = settings
        self.save('inputs.json', settings)
        for role in ('baseline', 'candidate'):
            record = q.read(self.folder / (role + '.json'))
            record['scope'] = 'comparative-benchmark'
            self.seal(role, record)
        self.plan = q.prepare(self.folder)

    def exports(self):
        folder = self.folder / 'exports'
        folder.mkdir()
        for run in self.plan['runs']:
            rows = []
            for workload in self.plan['protocol']['workloads']:
                warm = workload.startswith('warm-')
                for phase, seconds, rate in [('warmup', 10, 500), ('low', 30, 500),
                                             ('target', 120, 5000 if warm else 1000),
                                             ('overload', 30, 10000), ('recovery', 30, 500)]:
                    sent = rate * seconds
                    lost = 20000 if phase == 'overload' and run['role'] == 'baseline' else 0
                    p99 = 2000 if warm else 20000
                    rows.append(dict(workload=workload, phase=phase, sent=sent, received=sent-lost,
                                     matched=sent-lost, duplicates=0, lost=lost, generator_drops=0,
                                     latency_histogram_us=[[p99, sent-lost]], p99_us=p99,
                                     cpu_ns=seconds * 1600000000, rss_bytes=128 * 2**20, cache_entries=100,
                                     cpu_steal_ns=100, other_cpu_ns=200, recovery_ms=5000,
                                     peer_delta={'mixed': sent // 5, 'cold-distinct': sent}.get(workload, 0),
                                     post_load_lookup=True, cleanup_complete=True))
            deployment.export_run(self, folder, self.plan, run, rows)
        return q.profile.assemble(self.folder, self.plan, q.decode)

    def test_init_requires_calibration_and_does_not_change_deployment(self):
        self.folder = self.folder / 'new'
        self.cli('init', 0, '--comparative', 'technitium')
        data = q.read(self.folder / 'inputs.json')
        self.assertEqual(data, q.template(comparative='technitium'))
        self.assertIsNone(data['service_limits']['overload_qps'])
        self.assertFalse(data['comparative']['reserved'])
        self.assertNotIn('independent_traffic_observer', data)
        self.assertIsNone(q.template()['service_limits']['target_qps'])
        self.cli('freeze', 2)
        self.cli('init', 2, '--comparative', 'technitium', '--reference', 'technitium')

    def test_five_alternating_pairs_from_twenty_exports(self):
        self.exports()
        args = ('--plan-id', self.plan['plan_id'])
        receipt = json.loads(self.cli('freeze', 0).stdout)
        self.assertEqual(receipt['scheduled_runs'], 10)
        self.assertEqual([r['role'][0] for r in self.plan['runs']], list('bccbbccbbc'))
        self.assertEqual(len(list((self.folder / 'exports').iterdir())), 20)
        output = self.cli('assemble', 0, *args).stdout
        self.assertEqual(output, self.cli('summarize', 0, *args).stdout)
        data = json.loads(output)
        self.assertEqual(data['level'], 'comparative')
        self.assertEqual(data['assessment'], 'comparative-screen-passed')
        self.assertEqual(data['target_qualification_credit'], 0)
        self.assertEqual(data['target_host_campaign'], 'unqualified')
        self.assertEqual(data['uncertainty']['interval'], 'observed range')
        self.assertEqual(len(data['observations']), 300)
        self.assertEqual(data['observations'][12]['goodput_qps'], 5000)
        self.assertEqual(data['observations'][12]['cpu_steal_ns'], 100)
        self.assertIsNone(data['loss_events'][0]['nic_drops'])
        self.assertIsNone(data['loss_events'][0]['loss_by_stage'])
        path = self.folder / 'exports/01-baseline-generator.json'
        export = q.read(path)
        export['rows'][1]['matched'] -= 1
        self.save(path, export)
        self.assertIn('exports changed', self.cli('summarize', 2, *args).stderr)
        path.unlink()
        self.cli('summarize', 2, *args)

    def test_require_reserved_vm_external_client_and_matched_scope(self):
        for section, key, value in [('comparative', 'reserved', 1), ('comparative', 'comparison', 'unknown'),
                                    ('traffic_generator', 'generator_host_id', 'TEST-TARGET'),
                                    ('traffic_generator', 'generator_sha256', None),
                                    ('service_limits', 'overload_qps', 5000), ('service_limits', 'max_loss_ppm', 1),
                                    ('service_limits', 'max_cpu_percent', 101), ('service_limits', 'warm_qps', 500)]:
            changed = copy.deepcopy(self.settings)
            changed[section][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                q.check_inputs(changed)
        self.cli('freeze', 0)
        (self.folder / 'reservation').write_text('different window')
        args = ('--plan-id', self.plan['plan_id'])
        self.assertIn('reservation differs', self.cli('check', 2, *args).stderr)
        candidate = q.read(self.folder / 'candidate.json')
        candidate['scope'] = 'target-host-qualification'
        self.seal('candidate', candidate)
        with self.assertRaisesRegex(ValueError, 'target environment'):
            q.prepare(self.folder)

    def test_technitium_control_uses_the_comparative_build_scope(self):
        self.settings['comparative']['comparison'] = 'technitium'
        self.save('inputs.json', self.settings)
        (self.folder / 'baseline.json').unlink()
        machine = q.read(self.folder / 'candidate.json')['environment']
        with patch.object(q.profile, 'original_identity', return_value={'commit': 'a' * 40}), \
                patch.object(q.recorder, 'host_environment', return_value=machine):
            q.record_original(self.folder, 'comparative-benchmark')
            self.plan = q.prepare(self.folder)
        results = self.exports()
        for run in results['runs']:
            for row in run['rows']:
                if row['phase'] == 'overload':
                    row.update(lost=0, matched=row['sent'], received=row['sent'],
                               latency_histogram_us=[[row['p99_us'], row['sent']]])
        report = q.summarize(self.plan, results)
        self.assertEqual(report['threshold_failures'], [])
        self.assertEqual(report['workloads']['mixed']['goodput']['median_change_percent'], 0)
        self.assertEqual(report['target_qualification_credit'], 0)

    def test_comparative_exports_cannot_stand_in_for_an_observer(self):
        self.exports()
        plan = copy.deepcopy(self.plan)
        plan['level'] = 'deployment'
        plan['inputs'] = q.template()
        plan['inputs']['independent_traffic_observer']['generator_sha256'] = '1' * 64
        with self.assertRaisesRegex(ValueError, 'generator phase differs'):
            q.profile.assemble(self.folder, plan, q.decode)

    def test_cost_correlation_and_range(self):
        results = self.exports()
        row = results['runs'][1]['rows'][1]
        for field, value in [('cpu_steal_ns', False), ('other_cpu_ns', -1), ('matched', 0),
                             ('duplicates', 1), ('generator_drops', 1), ('cache_entries', 100001)]:
            with self.subTest(field=field), patch.dict(row, {field: value}), self.assertRaises(ValueError):
                q.summarize(self.plan, results)
        row.update(cpu_ns=row['cpu_ns']+1, rss_bytes=row['rss_bytes']+1, p99_us=20001,
                   latency_histogram_us=[[20001, row['matched']]])
        report = q.summarize(self.plan, results)
        self.assertEqual(set(report['threshold_failures']),
                         {f'pair 1 candidate local-authority/low {m}' for m in ('RSS', 'CPU', 'p99')})
        stats = report['workloads']['local-authority']['p99']
        self.assertEqual(stats['median_change_percent'], 0)
        self.assertEqual(stats['ratio_interval'], [1, 20001 / 20000])
        for index in (22, 27):
            with patch.dict(results['runs'][1]['rows'][index], peer_delta=1), self.assertRaisesRegex(
                    ValueError, 'cold query count differs'):
                q.summarize(self.plan, results)
        results['runs'].pop()
        with self.assertRaisesRegex(ValueError, 'incomplete paired series'):
            q.summarize(self.plan, results)

    def configure_builds(self):
        self.settings['comparative'].update(comparison='build', baseline_recipe='stock',
                                            candidate_recipe='no-thp-lto')
        self.save('inputs.json', self.settings)
        source = q.read(self.folder / 'baseline.json')['source']
        for role in ('baseline', 'candidate'):
            record = q.read(self.folder / (role + '.json'))
            name = self.settings['comparative'][role + '_recipe']
            record['source'] = source
            record['build'].update(profile=q.recipes.RECIPES[name][0],
                                   commands=[' '.join(q.recipes.command(name))])
            self.seal(role, record)

    def test_build_template_declares_no_implicit_recipes(self):
        self.folder = self.folder / 'build-plan'
        self.cli('init', 0, '--comparative', 'build')
        inputs = q.read(self.folder / 'inputs.json')
        self.assertEqual(inputs['comparative'], dict(comparison='build', reserved=False,
                         reservation_sha256=None, baseline_recipe=None, candidate_recipe=None))
        self.cli('freeze', 2)
        self.assertNotIn('baseline_recipe', q.template(comparative='acceleration')['comparative'])
        self.assertNotIn('candidate_recipe', q.template('acceleration')['reference'])

    def test_build_comparison_freezes_recipes_and_keeps_zero_credit(self):
        self.configure_builds()
        self.plan = q.prepare(self.folder)
        self.assertEqual(self.plan['protocol']['comparison'], 'build')
        self.assertEqual(len(self.plan['runs']), 10)
        self.assertEqual(q.summarize(self.plan, self.exports())['target_qualification_credit'], 0)
        self.cli('freeze', 0)
        args = ('--plan-id', self.plan['plan_id'])
        self.cli('check', 0, *args)
        self.settings['comparative']['candidate_recipe'] = 'mimalloc'
        self.save('inputs.json', self.settings)
        self.assertIn('recipe differs', self.cli('check', 2, *args).stderr)

    def test_build_mode_rejects_unknown_equal_missing_and_undeclared_recipes(self):
        self.configure_builds()
        for value in (None, 'stock', 'custom'):
            changed = copy.deepcopy(self.settings)
            changed['comparative']['candidate_recipe'] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'distinct named'):
                q.check_inputs(changed)
        del self.settings['comparative']['baseline_recipe']
        with self.assertRaisesRegex(ValueError, 'incomplete comparative'):
            q.check_inputs(self.settings)
        del self.settings['comparative']['candidate_recipe']
        self.settings['comparative']['comparison'] = 'acceleration'
        self.save('inputs.json', self.settings)
        with self.assertRaisesRegex(ValueError, 'locked release'):
            q.prepare(self.folder)

    def test_only_declared_build_differences_allowed(self):
        self.configure_builds()
        original = q.read(self.folder / 'candidate.json')
        for section, key, value in [
                ('build', 'commands', [' '.join(q.recipes.command('no-thp-lto')) + ' --all-features']),
                ('build', 'profile', 'release'), ('build', 'rustflags', '-Ctarget-cpu=native'),
                ('build', 'cargo_lock_sha256', 'f' * 64), ('build', 'cargo_build_jobs', '2'),
                ('build', 'toolchain', 'rustc 1.99.1 different'), ('build', 'cargo', 'cargo 1.99.1 different'),
                ('source', 'commit', 'e' * 40), ('source', 'crates_tree', 'e' * 40),
                ('source', 'vendor_tree', 'e' * 40), ('environment', 'cpu_model', 'other')]:
            changed = copy.deepcopy(original)
            changed[section][key] = value
            self.seal('candidate', changed)
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'recipe differs|unmatched'):
                q.prepare(self.folder)
