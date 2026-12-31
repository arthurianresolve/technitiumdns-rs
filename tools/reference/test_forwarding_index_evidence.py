"""Reject altered provenance, borrowed execution credit and rehashed wrong outcomes."""

import copy
import json
import unittest
from unittest.mock import patch

from runtime_test_fixture import REQUALIFIED_EVIDENCE_FIXTURE, recorded_runtime
import forwarding_index_evidence as evidence
import runtime_source
import verify_forwarding_index as gate


class ForwardingIndexEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(recorded_runtime(
            REQUALIFIED_EVIDENCE_FIXTURE, 'verify_forwarding_index', 'forwarding_index_evidence', 'native_stock_build'))
        cls.report = json.loads((gate.FOLDER / 'report.json').read_bytes())

    def test_published_report_matches_recorded_sources_and_group(self):
        self.assertEqual(gate.verify(), 10)

    def test_independent_mutations_reach_their_intended_invariants(self):
        changes = [
            (('schema',), True, 'scope or schema'),
            (('input_sha256',), '0' * 64, 'input digest'),
            (('scope', 'tls_execution'), True, 'scope or schema'),
            (('scope', 'dnssec_execution'), True, 'scope or schema'),
            (('scope', 'performance_credit'), True, 'scope or schema'),
            (('scope', 'accepted_mcdc_pairs'), 1, 'scope or schema'),
            (('scope', 'native_internal_callback_observations'), 0, 'scope or schema'),
            (('scope', 'validation'), 0, 'scope or schema'),
            (('scope', 'independent_review'), 'approved', 'scope or schema'),
            (('build', 'builds', 'linear', 'binary_sha256'), self.report['build']['builds']['index']['binary_sha256'], 'variants or stock'),
            (('build', 'builds', 'linear', 'policy_sha256'), '0' * 64, 'policy overlay'),
            (('build', 'runtime_source'), None, 'build contract'),
            (('build', 'runtime_source', 'schema'), True, 'build contract'),
            (('verification', 'source_sha256', evidence.SELF), '0' * 64, 'verification source'),
            (('observations', 'candidates', 0, 'observations'), 0, 'candidate observations'),
            (('observations', 'candidates', 0, 'observations_sha256'), '0' * 64, 'candidate observations'),
            (('observations', 'candidates', 0, 'execution', 'pid'), True, 'namespace qualified'),
            (('observations', 'original', 'physical'), [], 'original observation schedule'),
            (('observations', 'original', 'selectors', 'index-current'), [], 'original observation schedule'),
            (('observations', 'original_raw_sha256'), {}, 'raw artifact manifest'),
            (('observations', 'upstream_do', 'index'), True, 'upstream DO contract'),
            (('collection_gate', 'completion', 'exit_code'), 1, 'collection gate'),
            (('collection_gate', 'profiles'), [], 'collection gate'),
        ]
        for path, value, reason in changes:
            with self.subTest(path=path):
                changed = copy.deepcopy(self.report); cell = changed
                for part in path[:-1]: cell = cell[part]
                cell[path[-1]] = value
                with self.assertRaisesRegex(ValueError, reason): evidence.validate(changed)

    def test_rehashed_wrong_baseline_cannot_qualify_candidate_outcomes(self):
        for field, value in (('peer', 'private'), ('address', '192.0.2.99'), ('id', 44001),
                             ('peer_queries', 0), ('reference_internal_callbacks', None)):
            changed = copy.deepcopy(self.report)
            changed['observations']['original']['physical'][0][field] = value
            digest = evidence.sha_value(evidence.comparable(changed['observations']['original']['physical']))
            changed['observations']['physical_sha256'] = digest
            for row in changed['observations']['candidates']:
                if row['suite'] == 'daemon': row['observations_sha256'] = digest
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'physical baseline'):
                evidence.validate(changed)

    def test_execution_identity_cannot_be_borrowed_between_variants(self):
        changed = copy.deepcopy(self.report)
        changed['observations']['candidates'][1]['execution'] = changed['observations']['candidates'][0]['execution']
        with self.assertRaisesRegex(ValueError, 'PID reused'): evidence.validate(changed)

    def test_default_rejects_runtime_drift_and_archive_mode_does_not_qualify_it(self):
        actual = runtime_source.runtime_objects

        def altered(root, ref):
            result = actual(root, ref)
            return dict(result, crates='0' * 40) if ref == 'HEAD' else result

        with patch.object(runtime_source, 'runtime_objects', side_effect=altered):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current'):
                evidence.validate(self.report)
            self.assertEqual(evidence.validate(self.report, current=False), 10)
        for value in (0, 1, None, 'false'):
            with self.subTest(mode=value), self.assertRaisesRegex(ValueError, 'mode must be boolean'):
                evidence.validate(self.report, current=value)
        changed = copy.deepcopy(self.report); changed['build']['runtime_source'] = None
        with self.assertRaisesRegex(ValueError, 'build contract'):
            evidence.validate(changed, current=False)


if __name__ == '__main__':
    unittest.main()
