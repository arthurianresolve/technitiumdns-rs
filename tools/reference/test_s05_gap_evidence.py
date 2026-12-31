import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from runtime_test_fixture import CURRENT_S05_EVIDENCE_FIXTURE, recorded_runtime
from capture_s05_cache_evidence import validate_suite
import verify_s05_gap_evidence as gap
from verify_s05_gap_evidence import (CURRENT, validate_default_build, validate_integrated,
                                     validate_regression, validate_tc_regression)
import verify_s05_integrated_authority_current as current_authority
from replay_udp_port_reuse import validate as validate_udp_reuse


FOLDER = Path(__file__).resolve().parents[2] / 'evidence/s05/cache-state'


def observer(suite):
    record = json.loads((FOLDER / (suite + '.json')).read_bytes())
    run = record['runs'][2]
    return copy.deepcopy(run['snapshots']), run['report']


class S05GapEvidenceTests(unittest.TestCase):
    @recorded_runtime(CURRENT_S05_EVIDENCE_FIXTURE, 'verify_s05_gap_evidence')
    def test_default_capture_rejects_features_reused_artifacts_and_role_substitution(self):
        build = json.loads((CURRENT / 'build.json').read_bytes())
        binaries = {role: build[role]['binary_sha256'] for role in ('stock', 'observer')}
        validate_default_build(build, binaries)
        for mutate in (
                lambda b: b['stock'].update(features=['tdns-resolver/fixture-roots']),
                lambda b: b['observer'].update(profile='release'),
                lambda b: b['observer']['project_artifacts'][0].update(fresh=True),
                lambda b: b['stock']['project_artifacts'].pop(),
                lambda b: b['observer'].update(binary_sha256=b['stock']['binary_sha256'])):
            with self.subTest(mutation=mutate):
                changed = copy.deepcopy(build)
                mutate(changed)
                with self.assertRaisesRegex(ValueError, 'compiled role or feature identity'):
                    validate_default_build(changed, binaries)

    def test_missing_publication_is_rejected(self):
        rows, report = observer('view_atomic')
        rows.pop(0)
        with self.assertRaisesRegex(ValueError, 'event coverage'):
            validate_suite('view_atomic', rows, report)

    def test_wrong_selected_view_is_rejected(self):
        rows, report = observer('view_atomic')
        row = next(row for row in rows if row['event'] == 'warm')
        row['route'] = 7
        with self.assertRaisesRegex(ValueError, 'selected view'):
            validate_suite('view_atomic', rows, report)

    def test_scoped_zero_ttl_retention_is_rejected(self):
        rows, report = observer('ecs_stale_zero_ttl')
        row = rows[2]
        row['entries'][0]['network'] = '198.51.100.0/24'
        with self.assertRaisesRegex(ValueError, 'removed disjoint data or retained old data'):
            validate_suite('ecs_stale_zero_ttl', rows, report)

    def test_changed_peer_scope_is_rejected(self):
        rows, report = observer('ecs_v6_cap')
        rows[0]['entries'][0]['answer_scope'] = 'Some(Reported(56))'
        with self.assertRaisesRegex(ValueError, 'peer-reported scope'):
            validate_suite('ecs_v6_cap', rows, report)

    def test_integrated_inputs_cannot_be_omitted_or_reclassified(self):
        for field in ('source_sha256', 'fixtures_sha256'):
            with self.subTest(field=field):
                record = json.loads((FOLDER / 'integrated-a.json').read_bytes())
                with self.assertRaisesRegex(ValueError, 'inventory differs'):
                    validate_integrated(dict(record, **{field: None}), require_current=False)
                name, digest = record[field].popitem()
                with self.assertRaisesRegex(ValueError, 'inventory differs'):
                    validate_integrated(record, require_current=False)
                other = 'fixtures_sha256' if field == 'source_sha256' else 'source_sha256'
                record[other][name] = digest
                with self.assertRaisesRegex(ValueError, 'inventory differs'):
                    validate_integrated(record, require_current=False)

    def test_missing_integrated_authority_control_is_rejected(self):
        record = json.loads((FOLDER / 'integrated-a.json').read_bytes())
        record['local_authority_controls'] -= 1
        with self.assertRaisesRegex(ValueError, 'authority control missing'):
            validate_integrated(record, require_current=False)

    def test_missing_signed_stale_phase_is_rejected(self):
        record = json.loads((FOLDER / 'integrated-a.json').read_bytes())
        record['results'] = [row for row in record['results']
                             if not row.startswith('stale_signature_expiry first ')]
        with self.assertRaisesRegex(ValueError, 'stale case missing'):
            validate_integrated(record, require_current=False)

    def test_inferred_port_reuse_is_rejected(self):
        record = json.loads((FOLDER / 'udp-reuse-stock-a.json').read_bytes())
        record['trials'][0]['same_source_port'] = False
        with self.assertRaisesRegex(ValueError, 'literal UDP source-port reuse'):
            validate_udp_reuse(record)

    def test_early_reply_during_port_reuse_is_rejected(self):
        record = json.loads((FOLDER / 'udp-reuse-stock-a.json').read_bytes())
        record['trials'][0]['early_client_reply'] = True
        with self.assertRaisesRegex(ValueError, 'literal UDP source-port reuse'):
            validate_udp_reuse(record)

    def test_passing_before_regression_is_rejected(self):
        record = json.loads((FOLDER / 'malformed-regression.json').read_bytes())
        record['runs'][0]['trials'][0]['exit_code'] = 0
        with self.assertRaisesRegex(ValueError, 'assertion result differs'):
            validate_regression(record)

    def test_incomplete_tc_reconstructed_pair(self):
        validate_tc_regression(json.loads((FOLDER / 'incomplete-tc-regression.json').read_bytes()))

    def test_wrong_tc_failure_site_is_rejected(self):
        record = json.loads((FOLDER / 'incomplete-tc-regression.json').read_bytes())
        record['failure_site']['line'] += 1
        with self.assertRaisesRegex(ValueError, 'failure site differs'):
            validate_tc_regression(record)

    def test_tc_wrong_id_failure_is_rejected(self):
        record = json.loads((FOLDER / 'incomplete-tc-regression.json').read_bytes())
        record['runs'][0]['trials'][-1]['exit_code'] = 101
        with self.assertRaisesRegex(ValueError, 'outcome differs'):
            validate_tc_regression(record)

    def test_combined_current_gate_uses_refreshed_authority_pair_and_full_matrix(self):
        with (patch.object(gap.forwarder, 'verify') as full_matrix,
              patch.object(current_authority, 'verify') as current_pair,
              patch.object(gap, 'validate_integrated_build') as validate):
            gap.verify_signed(current=True)
        full_matrix.assert_called_once_with()
        current_pair.assert_called_once_with()
        self.assertEqual(validate.call_count, 2)
        self.assertTrue(all(call.kwargs == {} for call in validate.call_args_list))

    def test_combined_archive_gate_keeps_historical_authority_pair(self):
        with patch.object(gap, 'validate_integrated') as validate:
            gap.verify_signed(current=False)
        self.assertEqual(validate.call_count, 2)
        self.assertTrue(all(call.kwargs == {'require_current': False}
                            for call in validate.call_args_list))


if __name__ == '__main__':
    unittest.main()
