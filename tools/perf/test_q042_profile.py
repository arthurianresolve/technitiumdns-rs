"""Rehearse the two independent reference comparisons without allocating a DNS socket."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import prepare_q042 as q
import q042_profile as profile
import test_prepare_q042 as deployment


class ReferenceTests(unittest.TestCase):
    save = deployment.PreflightTests.save
    seal = deployment.PreflightTests.seal

    def setUp(self):
        deployment.PreflightTests.setUp(self)
        self.settings.update({k: v for k, v in q.template('acceleration').items()
                              if k in ('reference', 'service_limits')})
        self.settings['target_hardware']['cpu_affinity'] = list(range(12))
        self.settings['service_limits'].update(low_qps=100, overload_qps=120000)
        self.settings['reference'].update(dedicated=True, physical_cores=6, logical_cpus=12,
                                          memory_mib=16384, link_mbps=1000)
        for label in ('configuration', 'workload', 'approval'):
            (self.folder / label).write_text(label)
            obj = self.settings['reference'] if label == 'approval' else self.settings
            obj[label + '_sha256'] = q.recorder.digest_file(self.folder / label)
        self.save('inputs.json', self.settings)
        for role in ('baseline', 'candidate'):
            record = q.read(self.folder / (role + '.json'))
            record.update(scope='reference-platform')
            record['environment'].update(process_affinity=list(range(12)), logical_cpu_count=12)
            self.seal(role, record)
        self.plan = q.prepare(self.folder)

    def cli(self, operation, status, *args):
        process = subprocess.run([sys.executable, '-B', q.__file__, operation, str(self.folder), *args],
                                 timeout=15, capture_output=True, text=True)
        self.assertEqual(process.returncode, status, process.stderr)
        return process

    def test_require_proposal_approval_machine_and_private_plan_id(self):
        self.cli('freeze', 0)
        self.cli('check', 2)
        self.cli('check', 0, '--plan-id', self.plan['plan_id'])
        self.cli('check', 2, '--plan-id', '1' * 64)
        for section, key, value in [('reference', 'physical_cores', 5), ('reference', 'dedicated', 1),
                                    ('reference', 'memory_mib', 16383), ('reference', 'logical_cpus', 13),
                                    ('service_limits', 'warm_qps', 99999), ('service_limits', 'overload_qps', 100000),
                                    ('service_limits', 'cache_entries', 65536)]:
            changed = copy.deepcopy(self.settings)
            changed[section][key] = value
            self.save('inputs.json', changed)
            with self.subTest(key=key), self.assertRaises(ValueError):
                q.prepare(self.folder)
        self.save('inputs.json', self.settings)
        (self.folder / 'approval').write_text('changed')
        self.cli('check', 2, '--plan-id', self.plan['plan_id'])

    def test_quotas_must_support_the_allocated_machine(self):
        for limits in (dict(cpu_max='100000 100000'), dict(memory_max_bytes='4096')):
            for role in ('baseline', 'candidate'):
                record = q.read(self.folder / (role + '.json'))
                record['environment']['cgroup_limits'] = limits
                self.seal(role, record)
            with self.assertRaisesRegex(ValueError, 'quota'):
                q.prepare(self.folder)

    def test_malformed_input_and_nonfinite_numbers(self):
        for text in ['null', '{"a":1,"a":2}', '{"a":NaN}', '{"a":Infinity}']:
            (self.folder / 'inputs.json').write_text(text)
            self.assertNotIn('Traceback', self.cli('freeze', 2).stderr)

    def test_original_host_pins_and_nested_dependency(self):
        self.settings['reference']['comparison'] = 'technitium'
        self.save('inputs.json', self.settings)
        base = self.folder / 'baseline'
        base.unlink()
        base.mkdir()
        (self.folder / 'baseline.json').unlink()
        for suffix in ('', '.dll', '.deps.json', '.runtimeconfig.json'):
            (base / ('DnsServerApp' + suffix)).write_text('test')
        (base / 'DnsServerCore.dll').write_text('core')
        (base / 'runtime').mkdir()
        asset = base / 'runtime/test.so'
        asset.write_text('v1')
        pins = self.folder / 'evidence/s00/current'
        pins.mkdir(parents=True)
        self.save(pins / 'rebuild.json', dict(assembly_sha256={'DnsServerCore': q.recorder.sha256(b'core')},
                  sdk='test', source=dict(DnsServer=dict(commit='a' * 40))))
        host = q.read(self.folder / 'candidate.json')['environment']
        with patch.object(profile, 'ROOT', self.folder), patch.object(q.recorder, 'host_environment', return_value=host):
            q.record_original(self.folder)
            self.assertEqual(q.prepare(self.folder)['protocol']['comparison'], 'technitium')
            asset.write_text('v2')
            with self.assertRaisesRegex(ValueError, 'original host changed'):
                q.prepare(self.folder)
            (base / 'DnsServerCore.dll').write_text('changed')
            with self.assertRaisesRegex(ValueError, 'differs from S00'):
                q.prepare(self.folder)

    def exports(self):
        folder = self.folder / 'exports'
        folder.mkdir()
        limits = self.settings['service_limits']
        for run in self.plan['runs']:
            rows = []
            for workload in self.plan['protocol']['workloads']:
                for phase in self.plan['protocol']['phases']:
                    name, seconds = phase['name'], phase['seconds']
                    target = name == 'target' and workload.startswith('warm-')
                    sent = limits['warm_qps' if target else phase['rate']] * seconds
                    lost = sent // 6 if name == 'overload' and run['role'] == 'baseline' else 0
                    rows.append(dict(workload=workload, phase=name, sent=sent, observer_queries=sent,
                        generator_drops=0, matched=sent-lost, received=sent-lost, duplicates=0, lost=lost,
                        loss_by_stage=dict(listener=lost, observer=0, other=0, unknown=0),
                        latency_histogram_us=[[1, 1], [2000, sent-lost-1]], p99_us=2000,
                        peer_delta=int(workload in ('cold-distinct', 'mixed')), nic_drops=0,
                        rss_bytes=2**31, cpu_ns=seconds * 12 * 800_000_000, cache_entries=100000,
                        recovery_ms=5000, post_load_lookup=True, cleanup_complete=True))
            for origin, fields in profile.EXPORT_FIELDS.items():
                observations = []
                for row in rows:
                    keys = ['workload', 'phase', *fields]
                    if origin == 'host' and row['phase'] == 'recovery':
                        keys.extend(['recovery_ms', 'post_load_lookup', 'cleanup_complete'])
                    observations.append({k: row[k] for k in keys})
                name = f"{run['pair']:02}-{run['role']}-{origin}.json"
                tool = dict(host=run['daemon_sha256'], generator='1' * 64, observer='2' * 64)[origin]
                self.save(folder / name, dict(run, origin=origin, rows=observations,
                          plan_id=self.plan['plan_id'], tool_sha256=tool))
        return profile.assemble(self.folder, self.plan, q.read)

    def test_reconstruct_and_recheck_all_independent_observations(self):
        self.exports()
        args = ('--plan-id', self.plan['plan_id'])
        self.cli('freeze', 0)
        a = self.cli('assemble', 0, *args)
        self.assertEqual(a.stdout, self.cli('summarize', 0, *args).stdout)
        data = json.loads(a.stdout)
        self.assertEqual(data['assessment'], 'pending-independent-review')
        self.assertEqual(data['target_qualification_credit'], 0)
        self.assertEqual(len(data['observations']), 720)
        self.assertEqual(data['observations'][12]['goodput_qps'], 100000)
        self.assertEqual(data['observations'][12]['cpu_percent'], 80)
        path = self.folder / 'exports/12-candidate-observer.json'
        export = q.read(path)
        export['rows'][0]['peer_delta'] = 1
        self.save(path, export)
        self.assertIn('exports changed', self.cli('summarize', 2, *args).stderr)
        export['pair'] = 11
        self.save(path, export)
        self.assertIn('identity differs', self.cli('summarize', 2, *args).stderr)
        path.unlink()
        self.cli('summarize', 2, *args)

    def test_reference_cost_loss_and_histogram_boundaries(self):
        results = self.exports()
        row = results['runs'][1]['rows'][11]
        for key, value in [('observer_queries', True), ('generator_drops', 1), ('peer_delta', 1),
                           ('latency_histogram_us', [[2000, 2999]]), ('p99_us', 1),
                           ('latency_histogram_us', [[2000, 1], [2000, 2999]]), ('cache_entries', 100001)]:
            with self.subTest(key=key), patch.dict(row, {key: value}), self.assertRaises(ValueError):
                q.summarize(self.plan, results)
        with patch.dict(results['runs'][1]['rows'][12], cache_entries=99999), self.assertRaisesRegex(
                ValueError, 'warm cache occupancy'):
            q.summarize(self.plan, results)
        row.update(nic_drops=1, cpu_ns=row['cpu_ns']+1, rss_bytes=2**31+1, p99_us=2001,
                   latency_histogram_us=[[2001, row['matched']]])
        report = q.summarize(self.plan, results)
        self.assertEqual(len(report['threshold_failures']), 4)
        results['runs'][1]['rows'][14]['cleanup_complete'] = False
        with self.assertRaisesRegex(ValueError, 'cleanup'):
            q.summarize(self.plan, results)

    def test_technitium_is_a_comparison_and_never_approves_acceleration(self):
        results = self.exports()
        for run in results['runs']:
            if run['role'] == 'baseline':
                for row in run['rows']:
                    if row['phase'] == 'overload':
                        row.update(matched=row['sent'], received=row['sent'], lost=0,
                                   latency_histogram_us=[[2000, row['sent']]])
                        row['loss_by_stage']['listener'] = 0
        self.assertEqual(len(q.summarize(self.plan, results)['threshold_failures']), 6)
        self.plan['inputs']['reference']['comparison'] = 'technitium'
        self.assertEqual(q.summarize(self.plan, results)['threshold_failures'], [])
