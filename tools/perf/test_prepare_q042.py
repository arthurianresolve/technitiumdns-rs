"""Synthetic preflight controls. No network, deployment settings or target credit."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import prepare_q042 as q
import q042_profile as profile
import record_environment as recorder


def export_run(case, folder, plan, run, rows):
    """Write the prescribed inputs for one scheduled run."""
    origins = profile.COMPARATIVE_FIELDS if 'comparative' in plan['inputs'] else profile.EXPORT_FIELDS
    for origin, fields in origins.items():
        observations = []
        for row in rows:
            keys = ['workload', 'phase', *fields]
            if origin == 'host' and row['phase'] == 'recovery':
                keys.extend(['recovery_ms', 'post_load_lookup', 'cleanup_complete'])
            observations.append({k: row[k] for k in keys})
        name = f"{run['pair']:02}-{run['role']}-{origin}.json"
        tool = dict(host=run['daemon_sha256'], generator='1' * 64, observer='2' * 64)[origin]
        case.save(folder / name, dict(run, origin=origin, rows=observations,
                  plan_id=plan['plan_id'], tool_sha256=tool))


class PreflightTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name) / 'private'
        self.folder.mkdir()
        self.settings = q.template()
        self.settings.update(
            target_hardware=dict(host_id='test-target', kernel='test-kernel', nic='test-nic',
                                 driver='test-driver', queue_layout='2 RX, 2 TX',
                                 cpu_affinity=[2, 3], power_policy='fixed'),
            independent_traffic_observer=dict(generator_host_id='test-generator',
                                              observer_host_id='test-observer',
                                              generator_sha256='1' * 64, observer_sha256='2' * 64),
            service_limits=dict(low_qps=10, target_qps=100, overload_qps=150, min_goodput_qps=95,
                                max_loss_ppm=0, max_p99_us=2000, max_cpu_ns_per_reply=100000,
                                max_rss_bytes=10000000, max_recovery_ms=5000),
        )
        for label in ('configuration', 'workload'):
            (self.folder / label).write_text(label)
            self.settings[label + '_sha256'] = recorder.digest_file(self.folder / label)
        approval = self.folder / 'approval'
        approval.write_text('synthetic deployment reservation and service limits')
        self.settings['deployment'].update(reserved=True, production_equivalent=True,
                                           approval_sha256=recorder.digest_file(approval))
        self.save('inputs.json', self.settings)
        for role, revision in [('baseline', 'a'), ('candidate', 'b')]:
            binary = self.folder / role
            binary.write_bytes(role.encode())
            record = {
                'schema': recorder.SCHEMA, 'scope': 'target-host-qualification',
                'source': dict(commit=revision * 40, crates_tree=revision * 40, vendor_tree='f' * 40,
                               dirty=dict(clean=True, path_count=0, path_list_sha256=recorder.sha256(b''))),
                'build': dict(profile='release', commands=['cargo +1.99.1 build --release --locked'],
                              toolchain='rustc 1.99.1 synthetic', cargo='cargo 1.99.1 synthetic',
                              rustflags='', cargo_lock_sha256='5' * 64,
                              artifacts={'daemon': recorder.artifact_identity('daemon', binary, self.folder)}),
                'environment': dict(os='Linux', os_release='test-kernel', process_affinity=[2, 3],
                                    cpu_model='test', architecture='test', logical_cpu_count=4,
                                    cpu_policies=[], cgroup_limits={}),
            }
            self.seal(role, record)

    def save(self, name, value):
        (self.folder / name).write_text(json.dumps(value))

    def seal(self, role, record):
        record.pop('environment_id', None)
        record['environment_id'] = q.digest(record)
        self.save(role + '.json', record)

    def cli(self, operation, status=0):
        args = [sys.executable, '-B', q.__file__, operation, str(self.folder)]
        if operation in ('check', 'assemble', 'summarize'):
            args.extend(['--plan-id', self.plan_id])
        result = subprocess.run(args,
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, status, result.stderr)
        if operation == 'freeze' and not result.returncode:
            self.plan_id = json.loads(result.stdout)['plan_id']
        return result

    def test_blank_inputs_are_private_and_cannot_start_a_run(self):
        self.folder = self.folder / 'new'
        self.cli('init')
        self.assertEqual(self.folder.stat().st_mode & 0o077, 0)
        self.assertEqual(json.loads((self.folder / 'inputs.json').read_bytes()), q.template())
        self.cli('init', 2)
        self.cli('freeze', 2)
        self.assertFalse((self.folder / 'plan.json').exists())

    def test_freeze_check_and_reject_overwrite_or_edited_plan(self):
        frozen = self.cli('freeze')
        self.assertEqual(frozen.stdout, self.cli('check').stdout)
        receipt = json.loads(frozen.stdout)
        self.assertEqual(receipt['target_qualification_credit'], 0)
        self.assertEqual(receipt['target_host_campaign'], 'unqualified')
        plan = json.loads((self.folder / 'plan.json').read_bytes())
        self.assertEqual(receipt['plan_id'], plan.pop('plan_id'))
        self.assertEqual(receipt['plan_id'], q.digest(plan))
        self.assertEqual([row['pair'] for row in plan['runs']], [i for i in range(1, 13) for _ in range(2)])
        self.assertEqual([row['role'][0] for row in plan['runs']], list('bccb' * 6))
        self.cli('freeze', 2)
        plan['runs'].pop()
        self.save('plan.json', dict(plan, plan_id=q.digest(plan)))
        self.assertIn('frozen plan differs', self.cli('check', 2).stderr)

    def test_changed_limits_require_new_preregistration(self):
        self.cli('freeze')
        self.settings['service_limits']['max_loss_ppm'] = 1
        self.save('inputs.json', self.settings)
        self.assertIn('frozen plan differs', self.cli('check', 2).stderr)

    def test_same_generator_identity_cannot_observe_deployment(self):
        traffic = self.settings['independent_traffic_observer']
        traffic.update(observer_host_id='TEST-GENERATOR', observer_sha256=traffic['generator_sha256'])
        with self.assertRaisesRegex(ValueError, 'distinct identities'):
            q.check_inputs(self.settings)

    def test_deployment_binds_approval(self):
        self.cli('freeze')
        (self.folder / 'approval').write_text('different reservation')
        self.assertIn('approval differs', self.cli('check', 2).stderr)

    def test_invalid_budget_or_missing_independent_hardware(self):
        for section, field, value in (
            ('deployment', 'reserved', 1), ('deployment', 'production_equivalent', False),
            ('deployment', 'approval_sha256', None),
            ('service_limits', 'max_loss_ppm', False), ('service_limits', 'max_loss_ppm', -1),
            ('service_limits', 'target_qps', 10), ('service_limits', 'min_goodput_qps', 101),
            ('service_limits', 'max_p99_us', None), ('target_hardware', 'nic', 'lo'),
            ('target_hardware', 'cpu_affinity', [2, 2]), ('target_hardware', 'driver', ''),
            ('independent_traffic_observer', 'generator_host_id', 'test-target'),
            ('independent_traffic_observer', 'observer_host_id', 'test-target'),
        ):
            settings = json.loads(json.dumps(self.settings))
            settings[section][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                q.check_inputs(settings)

    def test_rehashed_environment_still_requires_matching_release_settings(self):
        original = (self.folder / 'candidate.json').read_bytes()
        for key, value in (
            ('scope', 'shared-host-loopback-diagnostic'), ('build.profile', 'debug'),
            ('build.rustflags', '-Ctarget-cpu=native'), ('build.cargo_lock_sha256', '6' * 64),
            ('build.commands', ['cargo build --release']), ('environment.cpu_model', 'other'),
            ('environment.process_affinity', [3]), ('source.dirty.clean', False),
        ):
            record = json.loads(original)
            path = key.split('.')
            node = record
            for part in path[:-1]:
                node = node[part]
            node[path[-1]] = value
            self.seal('candidate', record)
            with self.subTest(key=key), self.assertRaises(ValueError):
                q.prepare(self.folder)

    def test_receipt_digest_executable_and_distinct_roles(self):
        record = json.loads((self.folder / 'candidate.json').read_bytes())
        record['environment_id'] = '0' * 64
        self.save('candidate.json', record)
        with self.assertRaisesRegex(ValueError, 'digest changed'):
            q.prepare(self.folder)
        self.seal('candidate', record)
        (self.folder / 'candidate').write_bytes(b'baseline')
        with self.assertRaisesRegex(ValueError, 'daemon differs'):
            q.prepare(self.folder)
        record['build']['artifacts']['daemon'] = recorder.artifact_identity(
            'daemon', self.folder / 'candidate', self.folder)
        self.seal('candidate', record)
        with self.assertRaisesRegex(ValueError, 'same executable'):
            q.prepare(self.folder)

    def rehearsal(self):
        plan = q.prepare(self.folder)
        runs = []
        for scheduled in plan['runs']:
            rows = []
            for workload in plan['protocol']['workloads']:
                for phase in plan['protocol']['phases']:
                    name = phase['name']
                    sent = self.settings['service_limits'][phase['rate']] * phase['seconds']
                    candidate = scheduled['role'] == 'candidate'
                    received = (3150 if candidate else 3000) if name == 'overload' else sent
                    row = dict(workload=workload, phase=name, sent=sent, received=received,
                               matched=received, lost=sent - received, duplicates=0, nic_drops=0,
                               loss_by_stage=dict(listener=sent-received, observer=0, other=0, unknown=0),
                               p99_us=1050 if candidate else 1000, rss_bytes=1000000,
                               cpu_ns=received * (1050 if candidate else 1000))
                    row.update(peer_delta=int(workload in ('cold-distinct', 'mixed')),
                               latency_histogram_us=[[row['p99_us'], received]], cache_entries=100,
                               generator_drops=0, observer_queries=sent)
                    if name == 'recovery':
                        row.update(recovery_ms=5000, post_load_lookup=True, cleanup_complete=True)
                    rows.append(row)
            runs.append(dict(scheduled, rows=rows))
        return plan, dict(plan_id=plan['plan_id'], runs=runs)

    def export(self, plan, results):
        folder = self.folder / 'exports'
        folder.mkdir()
        for run, scheduled in zip(results['runs'], plan['runs'], strict=True):
            export_run(self, folder, plan, scheduled, run['rows'])

    def test_summary_alone_cannot_substitute_for_independent_exports(self):
        plan, results = self.rehearsal()
        self.cli('freeze')
        self.save('results.json', results)
        self.assertIn('generator.json', self.cli('summarize', 2).stderr)
        self.export(plan, results)
        self.assertIn('independent exports changed', self.cli('summarize', 2).stderr)
        self.cli('assemble', 2)  # Cannot overwrite the existing record.

    def test_frozen_deployment_rechecks_local_inputs_and_plan_identity(self):
        self.cli('freeze')
        self.plan_id = '0' * 64
        self.assertIn('independent frozen plan ID', self.cli('check', 2).stderr)
        for label in ('configuration', 'workload'):
            with self.subTest(label=label):
                (self.folder / label).write_text('changed')
                self.assertIn(label + ' differs', self.cli('check', 2).stderr)
                (self.folder / label).write_text(label)

    def test_deployment_rejects_incomplete_or_inconsistent_measurements(self):
        plan, results = self.rehearsal()
        for field, value in (('observer_queries', 99), ('generator_drops', 1),
                             ('latency_histogram_us', [[1000, 99]]), ('peer_delta', 1),
                             ('cpu_ns', 20_000_000_001), ('cache_entries', False)):
            changed = json.loads(json.dumps(results))
            changed['runs'][0]['rows'][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                q.summarize(plan, changed)
        results['runs'][0]['rows'][4]['cleanup_complete'] = False
        with self.assertRaisesRegex(ValueError, 'cleanup'):
            q.summarize(plan, results)

    def test_only_scheduled_regular_exports_are_accepted(self):
        plan, results = self.rehearsal()
        self.export(plan, results)
        folder = self.folder / 'exports'
        scheduled = folder / '01-baseline-observer.json'
        extra = folder / '13-baseline-observer.json'
        extra.write_bytes(scheduled.read_bytes())
        with self.assertRaisesRegex(ValueError, 'unexpected files'):
            q.profile.assemble(self.folder, plan, q.decode)
        scheduled.unlink()
        scheduled.symlink_to(extra)
        with self.assertRaisesRegex(ValueError, 'regular export'):
            q.profile.assemble(self.folder, plan, q.decode)

    def test_exact_five_percent_boundaries_and_no_credit(self):
        plan, results = self.rehearsal()
        self.cli('freeze')
        self.export(plan, results)
        assembled = self.cli('assemble')
        self.assertEqual(self.cli('summarize').stdout, assembled.stdout)
        report = json.loads(assembled.stdout)
        self.assertEqual(len(report['observations']), 720)
        self.assertEqual(report['threshold_failures'], [])
        self.assertEqual(report['target_qualification_credit'], 0)
        self.assertEqual(report['target_host_campaign'], 'unqualified')
        self.assertEqual(len(report['workloads']), 6)
        for workload in report['workloads'].values():
            for metric in workload.values():
                self.assertEqual(metric['median_change_percent'], 5.0)
                self.assertEqual(metric['ratio_interval'], [1.05, 1.05])
        self.assertEqual(len(plan['runs']), 24)
        self.assertEqual(plan['protocol']['phases'][2]['seconds'], 3600)

    def test_extra_loss_in_one_pair_cannot_hide_behind_median_gain(self):
        plan, results = self.rehearsal()
        row = results['runs'][1]['rows'][3]
        row.update(received=2999, matched=2999, lost=1501, latency_histogram_us=[[1050, 2999]])
        row['loss_by_stage']['listener'] = 1501
        self.cli('freeze')
        self.export(plan, results)
        self.cli('assemble', 1)
        report = json.loads(self.cli('summarize', 1).stdout)
        self.assertEqual(report['threshold_failures'], ['pair 1 local-authority/overload additional loss'])

    def test_observer_loss_invalidates_a_numerically_faster_pair(self):
        plan, results = self.rehearsal()
        row = results['runs'][1]['rows'][3]
        row['loss_by_stage'].update(listener=1349, observer=1)
        report = q.summarize(plan, results)
        self.assertEqual(report['threshold_failures'], ['pair 1 candidate local-authority/overload observer loss'])
        self.assertTrue(any(event['loss_by_stage']['observer'] == 1 and event['lost'] == 1350
                            for event in report['loss_events']))

    def test_loss_attribution_is_exhaustive_and_not_inferred(self):
        plan, results = self.rehearsal()
        row = results['runs'][0]['rows'][3]
        for change in (None, {}, dict(listener=1500, observer=False, other=0, unknown=0),
                       dict(listener=1500, observer=1, other=0, unknown=0),
                       dict(listener=1501, observer=0, other=0, unknown=-1)):
            row['loss_by_stage'] = change
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'loss attribution'):
                q.summarize(plan, results)

    def test_mismatched_results_are_not_comparable(self):
        plan, results = self.rehearsal()
        for change in (
            lambda r: r.update(plan_id='other'),
            lambda r: r['runs'].pop(),
            lambda r: r['runs'].reverse(),
            lambda r: r['runs'][0].update(daemon_sha256='wrong'),
            lambda r: r['runs'][0]['rows'].pop(),
            lambda r: r['runs'][0]['rows'][0].update(matched=99),
            lambda r: r['runs'][0]['rows'][0].update(sent=99),
            lambda r: r['runs'][0]['rows'][0].update(lost=1),
            lambda r: r['runs'][0]['rows'][4].update(post_load_lookup=False),
            lambda r: r['runs'][0]['rows'][11].update(peer_delta=1),
            lambda r: r['runs'][0]['rows'][11].update(peer_delta=False),
        ):
            changed = json.loads(json.dumps(results))
            change(changed)
            with self.subTest(line=change.__code__.co_firstlineno), self.assertRaises(ValueError):
                q.summarize(plan, changed)

    def test_absolute_failures_and_regressions_are_reported_separately(self):
        plan, results = self.rehearsal()
        for run in results['runs']:
            if run['role'] == 'candidate':
                run['rows'][1].update(p99_us=1051, cpu_ns=1051 * 300, latency_histogram_us=[[1051, 300]])
                run['rows'][3].update(received=3149, matched=3149, lost=1351, latency_histogram_us=[[1050, 3149]])
                run['rows'][3]['loss_by_stage']['listener'] = 1351
        target = results['runs'][0]['rows'][2]
        received = target['sent'] * 94 // 100
        target.update(received=received, matched=received, lost=target['sent'] - received,
                      cpu_ns=received * 100001, p99_us=2001, rss_bytes=10000001,
                      latency_histogram_us=[[2001, received]])
        target['loss_by_stage']['listener'] = target['lost']
        results['runs'][0]['rows'][4].update(recovery_ms=5001)
        failures = q.summarize(plan, results)['threshold_failures']
        self.assertEqual(set(failures), {
            *('pair 1 baseline local-authority/target ' + name for name in ('RSS', 'loss', 'CPU', 'p99', 'goodput')),
            'pair 1 baseline local-authority/recovery time',
            'local-authority paired p99', 'local-authority paired cpu', 'local-authority paired goodput',
        })
