"""Reject borrowed builds, forged execution receipts and changed admission outcomes."""

import copy
import hashlib
import json
import unittest
from unittest.mock import patch

from runtime_test_fixture import REQUALIFIED_EVIDENCE_FIXTURE, recorded_runtime
import observe_admission_cache as previous
import runtime_source
import verify_admission_cache_refresh as gate


class AdmissionCacheRefreshTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(recorded_runtime(
            REQUALIFIED_EVIDENCE_FIXTURE, 'verify_admission_cache_refresh', 'admission_cache_refresh',
            'observe_admission_cache', 'native_stock_build',
            *(module.__name__ for module in previous.SUITES.values())))
        cls.report = json.loads((gate.FOLDER / 'report.json').read_bytes())

    def test_recorded_report_and_group_cover_eight_daemons(self):
        self.assertEqual(gate.verify(), 8)

    def test_current_wire_outcomes_preserve_the_frozen_common_input_result(self):
        old = json.loads((gate.case.ROOT / 'evidence/s05/resolver-admission-cache-68700e9.json').read_bytes())
        previous.verify(old, require_current=False)
        for suite in previous.SUITES:
            strip = lambda report: {k: v for k, v in report.items() if k not in ('process_id', 'provenance')}
            self.assertEqual(strip(old['runs'][0]['suites'][suite]['report']),
                             strip(self.report['admission']['runs'][0]['suites'][suite]['report']))

    def test_inherited_cache_and_provenance_controls_reach_current_snapshots(self):
        previous.controls(self.report['admission'])

    def test_changed_metadata_reaches_the_intended_guard(self):
        changes = [
            (('schema',), True, 'schema or scope'),
            (('scope', 'validation'), 0, 'schema or scope'),
            (('scope', 'representative_load'), True, 'schema or scope'),
            (('scope', 'performance_credit'), True, 'schema or scope'),
            (('scope', 'accepted_mcdc_pairs'), 1, 'schema or scope'),
            (('scope', 'independent_review'), 'approved', 'schema or scope'),
            (('build', 'source_sha256', gate.case.SELF), '0' * 64, 'source manifest'),
            (('build', 'observer', 'binary_sha256'), self.report['build']['stock']['binary_sha256'], 'build variants'),
            (('build', 'observer', 'overlay_sha256'), '0' * 64, 'observer overlay'),
            (('build', 'observer', 'project_artifacts', 0, 'fresh'), True, 'complete repository package set'),
            (('executions', 0, 'role'), 'observer', 'trial schedule'),
            (('executions', 0, 'exit_code'), True, 'process or namespace'),
            (('executions', 0, 'execution', 'pid'), 0, 'process or namespace'),
            (('executions', 0, 'execution', 'netns'), self.report['executions'][0]['execution']['parent_netns'], 'process or namespace'),
            (('executions', 0, 'daemon_pid'), self.report['executions'][1]['daemon_pid'], 'process identity reused'),
            (('executions', 0, 'report_sha256'), '0' * 64, 'report binding'),
            (('executions', 0, 'stderr_sha256'), '0' * 64, 'report binding'),
            (('admission', 'runs', 2, 'suites', 'negative', 'snapshots', 0, 'global_flights'), 1, 'identity or counters'),
        ]
        for path, value, reason in changes:
            with self.subTest(path=path):
                changed = copy.deepcopy(self.report); cell = changed
                for part in path[:-1]: cell = cell[part]
                cell[path[-1]] = value
                with self.assertRaisesRegex(ValueError, reason): gate.validate(changed)

    def test_rehashing_a_changed_client_answer_cannot_bypass_original_comparison(self):
        changed = copy.deepcopy(self.report)
        typed = changed['admission']['runs'][0]['suites']['positive']['report']
        typed['rows'][0]['client']['answer'] = '192.0.2.99'
        changed['executions'][1]['report_sha256'] = hashlib.sha256((json.dumps(typed, indent=2) + '\n').encode()).hexdigest()
        with self.assertRaises(ValueError): gate.validate(changed)

    def test_current_freshness_remains_mandatory(self):
        actual = runtime_source.runtime_objects

        def altered(root, ref):
            result = actual(root, ref)
            return dict(result, crates='0' * 40) if ref == 'HEAD' else result

        with patch.object(runtime_source, 'runtime_objects', side_effect=altered):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current'):
                gate.validate(self.report)
            self.assertEqual(gate.validate(self.report, current=False), 8)
        for mode in (0, 1, None, 'false'):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, 'mode must be boolean'):
                gate.validate(self.report, current=mode)


if __name__ == '__main__':
    unittest.main()
