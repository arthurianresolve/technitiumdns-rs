"""Negative controls for policy outcomes, completeness and capture provenance."""

import json
from pathlib import Path
import unittest

from compare_pq_policy import validate_summary, verify_record
from reviewed_evidence import LATEST_PQ_REPLAY


ROOT = Path(__file__).resolve().parents[2]


class PqPolicyTests(unittest.TestCase):
    def setUp(self):
        self.report = json.loads((ROOT / f'evidence/s05/pq-dnssec-policy-{LATEST_PQ_REPLAY[:7]}.json').read_bytes())
        self.summary = self.report['summary']

    def row(self, workload):
        return next(row for row in self.summary['cases']
                    if row['workload'] == workload and row['route'] == 'forward')

    def test_archived_record_satisfies_policy_and_provenance(self):
        verify_record(self.report, ROOT, require_current=False)

    def test_classical_fallback_cannot_satisfy_strict_view(self):
        self.row('dnssec_dual_pq_leaf_bad')['observations'][1].update(rcode=0, ad=True, ede=[])
        with self.assertRaisesRegex(ValueError, 'validation outcome'):
            validate_summary(self.summary)

    def test_default_view_keeps_classical_alternative(self):
        self.row('dnssec_dual_pq_leaf_bad')['observations'][0].update(
            rcode=2, ad=False, ede=[{'code': 6, 'text': ''}])
        with self.assertRaisesRegex(ValueError, 'validation outcome'):
            validate_summary(self.summary)

    def test_outcomes_cannot_redefine_expected_policy(self):
        self.row('dnssec_mixed_ds_19')['strict_secure'] = True
        with self.assertRaisesRegex(ValueError, 'independent expectation'):
            validate_summary(self.summary)

    def test_missing_and_duplicate_routes_are_rejected(self):
        self.summary['cases'].pop()
        with self.assertRaisesRegex(ValueError, 'workload/route matrix'):
            validate_summary(self.summary)
        self.summary['cases'].append(self.summary['cases'][0])
        with self.assertRaisesRegex(ValueError, 'workload/route matrix'):
            validate_summary(self.summary)

    def test_missing_encrypted_route_is_rejected(self):
        self.summary['cases'] = [row for row in self.summary['cases'] if row['route'] != 'dot']
        with self.assertRaisesRegex(ValueError, 'workload/route matrix'):
            validate_summary(self.summary)

    def test_hybrid_route_must_match_hybrid_policy(self):
        row = self.row('dnssec_algorithm_18')
        row['route'] = 'dot'
        with self.assertRaisesRegex(ValueError, 'workload/route matrix'):
            validate_summary(self.summary)

    def test_hybrid_route_requires_hybrid_tls_and_ecs_evidence(self):
        row = next(row for row in self.summary['cases']
                   if row['workload'] == 'dnssec_algorithm_18' and row['route'] == 'dot')
        row['hybrid_required'] = False
        with self.assertRaisesRegex(ValueError, 'enforce hybrid TLS'):
            validate_summary(self.summary)
        row['hybrid_required'] = True
        row['upstream_ecs'] = []
        with self.assertRaisesRegex(ValueError, 'upstream ECS'):
            validate_summary(self.summary)

    def test_client_ecs_response_scope_is_checked(self):
        row = next(row for row in self.summary['cases']
                   if row['workload'] == 'dnssec_algorithm_18' and row['route'] == 'dot')
        row['observations'][0]['ecs']['scope'] = 0
        with self.assertRaisesRegex(ValueError, 'lost client ECS'):
            validate_summary(self.summary)

    def test_warm_proof_cannot_cross_policy(self):
        self.row('dnssec_mixed_ds_18')['observations'][3]['ad'] = True
        with self.assertRaisesRegex(ValueError, 'validation outcome'):
            validate_summary(self.summary)

    def test_cd_cannot_assert_authentication_for_failed_validation(self):
        self.row('dnssec_dual_both_leaf_bad')['observations'][4]['ad'] = True
        with self.assertRaisesRegex(ValueError, 'CD must allow unchecked'):
            validate_summary(self.summary)

    def test_missing_peer_observer_is_rejected(self):
        self.row('dnssec_algorithm_19')['cold_peer_queries'] = 0
        with self.assertRaisesRegex(ValueError, 'positive peer observer'):
            validate_summary(self.summary)

    def test_repeated_process_is_rejected(self):
        self.report['runs'][1]['test_process'] = self.report['runs'][0]['test_process']
        with self.assertRaisesRegex(ValueError, 'two distinct test processes'):
            verify_record(self.report, ROOT, require_current=False)

    def test_changed_replay_summary_is_rejected(self):
        self.report['replay_summary_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'replay summary digest changed'):
            verify_record(self.report, ROOT, require_current=False)

    def test_unisolated_run_is_rejected(self):
        namespace = self.report['runs'][1]['network_namespace']
        namespace['inner_namespace'] = namespace['outer_namespace']
        with self.assertRaisesRegex(ValueError, 'isolated to loopback'):
            verify_record(self.report, ROOT, require_current=False)

    def test_missing_route_observations_are_rejected(self):
        self.report['runs'][0]['network_namespace']['routes'] = {}
        with self.assertRaisesRegex(ValueError, 'isolated to loopback'):
            verify_record(self.report, ROOT, require_current=False)

    def test_changed_peer_source_is_rejected(self):
        self.report['probe_source']['tree'] = '0' * 40
        with self.assertRaisesRegex(ValueError, 'synthetic peer source'):
            verify_record(self.report, ROOT, require_current=False)


if __name__ == '__main__':
    unittest.main()
