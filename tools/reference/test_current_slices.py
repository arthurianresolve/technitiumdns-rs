"""Mutation checks below the digest pins for the current S00–S04 evidence."""

from copy import deepcopy
import json
import unittest

from compare import ROOT
from observe_feed_status import validate as validate_feed
from verify_current_transport import (
    GROUPS, check_views, derive, destination_pair, doq_pairs, extra_pairs, pressure_pairs, section_pairs,
    validate_map, validate_reports,
)
from verify_feed_decisions import validate as validate_feed_decisions
from verify_foundation import verify_probe, verify_decisions, verify_config, verify_rebuild
from verify_policy_decisions import validate as validate_policy


def read(name):
    return json.loads((ROOT / 'evidence' / (name + '.json')).read_bytes())


class FoundationTests(unittest.TestCase):
    def test_control_must_fail_before_output(self):
        report = read('s00/current/rebuild')
        report['assembly_control']['stdout_bytes'] = 1
        with self.assertRaisesRegex(ValueError, 'assembly control'):
            verify_rebuild(ROOT, report, read('s01/current/linux-package'), read('s04/feed-status/daemon'))

    def test_pattern_is_unmapped(self):
        report = read('s01/current/decision-probe')
        report['cases']['pattern-000']['verified_branch_path'] = 'F'
        with self.assertRaisesRegex(ValueError, 'probe paths'):
            verify_probe(ROOT, report)

    def test_s02_counts_outputs_calls_and_identity(self):
        for mutation in ('false-zero', 'missing', 'wrong-input', 'reused', 'wrong-verdict', 'wrong-call'):
            with self.subTest(mutation=mutation):
                report = read('s02/current/decisions')
                row = report['cases']['S02-DZ-PROBE-04']
                if mutation == 'false-zero':
                    row['branches']['count_valid']['true'] = False
                elif mutation == 'missing':
                    del row['branches']['count_valid']
                elif mutation == 'wrong-input':
                    row['input'] = '445a04'
                elif mutation == 'reused':
                    row['profile_sha256'] = report['cases']['S02-DZ-PROBE-02']['profile_sha256']
                elif mutation == 'wrong-verdict':
                    row['ordinary'] = row['instrumented'] = 'v2'
                else:
                    row['branches']['count_valid']['function_calls'] = 0
                with self.assertRaises(ValueError):
                    verify_decisions(ROOT, report)

    def test_dc_upper_bound_is_skipped_when_zero(self):
        report = read('s02/config-header/decisions')
        report['cases']['S02-CONFIG-002']['counts'][2] = [0, 1]
        with self.assertRaisesRegex(ValueError, 'DC branch'):
            verify_config(ROOT, report)


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.base = read('s03/current/map')

    def test_stale_tree(self):
        self.base['crate_tree'] = '0' * 40
        with self.assertRaisesRegex(ValueError, 'Reopen'):
            validate_map(ROOT, self.base)

    def test_folded_must_be_named_and_inactive(self):
        site = next(s for s in self.base['sites'] if 'folded' in s)
        site['folded']['symbol'] = site['occurrences'][0]['compiled_occurrence']
        with self.assertRaisesRegex(ValueError, 'reconciliation'):
            validate_map(ROOT, self.base)

    def test_cross_suite_profile_reuse(self):
        reports = [read('s03/current/' + name) for name in GROUPS]
        reports[-1]['trials'][0]['default']['profile_sha256'] = reports[0]['trials'][1]['plain']['profile_sha256']
        with self.assertRaisesRegex(ValueError, 'profile reused'):
            validate_reports(ROOT, self.base, reports)

    def test_unpaired_counts_must_also_repeat(self):
        reports = [read('s03/current/' + name) for name in GROUPS]
        row = reports[GROUPS.index('matrix')]['trials'][1]['plain']
        row['counts']['4.0'] = [0, 1, 1]
        with self.assertRaisesRegex(ValueError, 'matrix/plain repeated branch'):
            validate_reports(ROOT, self.base, reports)

    def test_unevaluated_is_distinct_from_an_uncalled_function(self):
        rows = {r['slot']: r for r in derive(ROOT)['slots'] if r.get('matrix_gap') == 'not evaluated'}
        self.assertEqual(len(rows), 66)
        self.assertEqual(sum(r['function_entered'] for r in rows.values()), 12)
        self.assertGreater(rows['4.0']['per_trial']['function_entries'], 0)
        self.assertEqual(rows['3.0']['per_trial'], dict(true=0, false=0, function_entries=0))

    def test_callsite_counts_cannot_be_merged(self):
        calls = read('s03/current/destination')
        for row, count in zip(calls['observations'][0]['calls'], (2, 0), strict=True):
            row['count'] = count
        with self.assertRaisesRegex(ValueError, 'attribution'):
            destination_pair(ROOT, self.base, read('s03/current/matrix'), calls)

    def test_authority_count_mismatch_must_skip_additionals(self):
        report = read('s03/current/sections')
        report['trials'][0]['authority']['counts']['150.0'] = [0, 7, 7]
        with self.assertRaisesRegex(ValueError, 'authority loss'):
            section_pairs(ROOT, self.base, report)

    def test_diagnostic_retry_must_recheck_size_and_preserve_fitting_answer(self):
        for mutation in ('skipped-retry', 'lost-answer'):
            with self.subTest(mutation=mutation):
                report = read('s03/current/sections')
                trial = report['trials'][1]
                if mutation == 'skipped-retry':
                    trial['diagnostic']['counts']['154.0'] = [1, 0, 2]
                else:
                    trial['diagnostic-only']['outcome']['reply'] = trial['diagnostic']['outcome']['reply']
                with self.assertRaises(ValueError):
                    section_pairs(ROOT, self.base, report)

    def test_doq_checkout_must_be_attributable(self):
        report = read('s03/current/doq')
        report['trials'][1]['pool/reopen']['counts']['196.0'] = [1, 0, 2]
        with self.assertRaisesRegex(ValueError, 'checkout attribution'):
            doq_pairs(self.base, report)

    def test_doq_capacity_requires_one_eviction(self):
        pressure = read('s03/current/pressure')
        pressure['trials'][1]['doq-capacity']['counts']['193.0'] = [0, 17, 17]
        with self.assertRaisesRegex(ValueError, 'capacity or expiry attribution'):
            pressure_pairs(ROOT, self.base, pressure, read('s03/current/cold'))

    def test_doq_cold_caller_must_evaluate_retry_guard(self):
        cold = read('s03/current/cold')
        cold['trials'][0]['stream-cold']['counts']['194.0'] = [0, 0, 1]
        with self.assertRaisesRegex(ValueError, 'stream retry attribution'):
            pressure_pairs(ROOT, self.base, read('s03/current/pressure'), cold)

    def test_doq_view_must_have_a_distinct_connection(self):
        report = read('s03/current/doq-views')
        report['runs'][1]['peer_connections_by_step'][2] = [0]
        with self.assertRaisesRegex(ValueError, 'view partition'):
            check_views(ROOT, self.base, report)

    def test_second_trial_must_reproduce_short_circuit(self):
        report = read('s03/current/extra')
        report['trials'][1]['ipv6-unspecified']['counts']['81.0'] = [0, 1, 1]
        with self.assertRaisesRegex(ValueError, 'trace differs'):
            extra_pairs(self.base, report)


class PolicyTests(unittest.TestCase):
    def test_refresh_rejects_lost_proofs_or_changed_observations(self):
        name = 'forwarding-decisions'
        baseline = read('s04/' + name)
        original = read('s04/current/' + name)
        for mutation in ('skip', 'different-symbol', 'decision', 'pair', 'control', 'dispatch', 'rule', 'binary'):
            with self.subTest(mutation=mutation):
                report = deepcopy(original)
                row = report['observations'][4]
                if mutation == 'skip':
                    row['branch_counts_true_false'][1] = [0, 1]
                elif mutation == 'different-symbol':
                    row['occurrence'] += 'x'
                elif mutation == 'decision':
                    row['outcome'] = 1
                elif mutation == 'pair':
                    report['pairs'][1]['fixed_by_rule_stimulus'] = []
                elif mutation == 'control':
                    report['controls_rejected'].pop()
                elif mutation == 'dispatch':
                    row['application']['rcode'] = 2
                elif mutation == 'rule':
                    row['rules']['condition_values'][0] = False
                else:
                    row['binary_sha256'] = '0' * 64
                with self.assertRaises(ValueError):
                    validate_policy(report, baseline)

    def test_zero_invocations_cannot_be_false(self):
        record = read('s04/current/report-mode-decisions')
        record['observations'][0]['ede_gate']['invocations'] = False
        with self.assertRaisesRegex(ValueError, 'invocation'):
            validate_policy(record, read('s04/report-mode-decisions'))

    def test_feed_validator_does_not_count_as_changed_content(self):
        report = read('s04/feed-status/decisions')
        report['trials'][0]['validator']['counts'][2] = [0, 1]
        with self.assertRaisesRegex(ValueError, 'refresh path'):
            validate_feed_decisions(ROOT, report)

    def test_reject_304_without_a_cache_claiming_publication(self):
        report = read('s04/feed-status/decisions')
        report['trials'][1]['cold-304']['outcome']['published'] = True
        with self.assertRaisesRegex(ValueError, 'publication'):
            validate_feed_decisions(ROOT, report)

    def test_feed_clocks_cannot_move_on_failure_or_restart(self):
        for position, field, value in [(2, 1, 123), (3, 3, '0' * 64), (4, 0, 0), (1, 0, -1)]:
            with self.subTest(position=position):
                report = read('s04/feed-status/daemon')
                report['runs'][1]['states']['b'][position][field] = value
                with self.assertRaises(ValueError):
                    validate_feed(report)
