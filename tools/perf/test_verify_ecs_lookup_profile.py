"""Integrity and scope checks for the retained MI-028 profile."""

import copy
import json
from pathlib import Path
import tempfile
import unittest

import verify_ecs_lookup_profile as verifier


class EcsLookupProfileTests(unittest.TestCase):
    def setUp(self):
        self.root = verifier.ROOT
        self.report = json.loads(verifier.DEFAULT_REPORT.read_text())
        self.expected = {
            (family, views, scopes)
            for family in verifier.EXPECTED_FAMILIES
            for views in verifier.EXPECTED_VIEWS
            for scopes in verifier.EXPECTED_SCOPES
        }

    def test_retained_profile_passes_source_and_artifact_checks(self):
        result = verifier.validate(self.root, verifier.DEFAULT_REPORT)
        self.assertEqual(result['runtime_source_binding'], 'passed')
        self.assertEqual(result['address_families'], ['ipv4', 'ipv6'])
        self.assertEqual(result['workloads_per_run'], 40)
        self.assertEqual(result['independent_process_runs'], 2)

    def test_changed_raw_csv_digest_is_rejected(self):
        run = copy.deepcopy(self.report['runs']['run-a'])
        run['raw_csv_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'CSV digest differs'):
            verifier.validate_run(self.root, 'run-a', run, self.expected, ['ipv4', 'ipv6'])

    def test_json_workload_cannot_disagree_with_raw_csv(self):
        run = copy.deepcopy(self.report['runs']['run-a'])
        run['workloads'][0]['sample_count'] += 1
        with self.assertRaisesRegex(ValueError, 'JSON and CSV differ'):
            verifier.validate_run(self.root, 'run-a', run, self.expected, ['ipv4', 'ipv6'])

    def test_profile_rejects_a_changed_measurement_plan(self):
        changed = copy.deepcopy(self.report)
        changed['method']['warmup_samples_per_workload'] = 1
        profile_dir = verifier.DEFAULT_REPORT.parent
        with tempfile.TemporaryDirectory(dir=profile_dir) as temporary:
            path = Path(temporary) / 'changed-report.json'
            path.write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError, 'sampling plan differs'):
                verifier.validate(self.root, path)

    def test_profile_rejects_a_runtime_crate_benchmark_path(self):
        changed = copy.deepcopy(self.report)
        changed['build']['benchmark_source']['path'] = 'crates/tdns-cache/examples/ecs_lookup.rs'
        profile_dir = verifier.DEFAULT_REPORT.parent
        with tempfile.TemporaryDirectory(dir=profile_dir) as temporary:
            path = Path(temporary) / 'changed-report.json'
            path.write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError, 'benchmark source digest differs'):
                verifier.validate(self.root, path)

    def test_artifact_paths_cannot_escape_repository(self):
        run = copy.deepcopy(self.report['runs']['run-a'])
        run['raw_csv'] = '../outside.csv'
        with self.assertRaisesRegex(ValueError, 'path escapes repository'):
            verifier.validate_run(self.root, 'run-a', run, self.expected, ['ipv4', 'ipv6'])


if __name__ == '__main__':
    unittest.main()
