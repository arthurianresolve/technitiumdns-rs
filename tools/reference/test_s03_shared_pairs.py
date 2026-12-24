"""Keep singleton pair claims tied to isolated actual compiled evaluations."""

import copy
import json
import unittest
from unittest.mock import patch

import s03_shared_pairs as pairs
import s03_cli_pairs as cli_pairs
from compare_resolver_validation import same_record
from s03_shared_measurements import SUPPLEMENTS
from verify_current_transport import GROUPS
from archived_s03_fixture import archived_root

from verify_s03_matrix import slots


ROOT = archived_root()


def read(name):
    return json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())


class SharedPairTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared, cls.measurements = read('shared-inventory'), read('shared-measurements')
        cls.source, cls.crosswalk = read('source-syntax'), read('source-crosswalk')
        cls.reports = {name: read(name) for name in (*GROUPS, *SUPPLEMENTS)}

    def derive(self, measurements=None, shared=None):
        return pairs.derive(ROOT, shared or self.shared, measurements or self.measurements,
                            self.reports, self.source, self.crosswalk)

    def test_pairs_and_all_open_slots_reconstruct_without_reading_the_old_ledger(self):
        data = self.derive()
        self.assertTrue(same_record(data, read('shared-pairs')))
        self.assertEqual(data['totals']['candidate pair'], 102)
        self.assertEqual(data['totals']['no linked counter'], 92)
        self.assertEqual(len(data['slots']), 772)
        self.assertIsNone(data['release_denominator'])
        self.assertIsNone(data['release_coverage_percent'])
        self.assertEqual(data['review_status'], 'pending independent review')

    def test_missing_endpoint_or_changed_outcome_reopens_the_pair(self):
        key, _, (group, left), _, _ = pairs.SINGLETONS[0]
        digest = self.reports[group]['trials'][0][left]['profile_sha256']
        for mutation in ('omit', 'flip', 'second-entry', 'second-evaluation', 'unevaluated'):
            data = copy.deepcopy(self.measurements)
            counts = data['profiles'][digest]
            if mutation == 'omit':
                counts.pop(key)
            elif mutation == 'flip':
                counts[key] = [1, 0, 1]
            elif mutation == 'second-entry':
                counts[key] = [0, 1, 2]
            elif mutation == 'second-evaluation':
                counts[key] = [0, 2, 1]
            else:
                counts[key] = [0, 0, 1]
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'one entry and one evaluation'):
                self.derive(data)

    def test_a_failure_in_the_second_trial_also_reopens_the_pair(self):
        key, _, _, (group, right), _ = pairs.SINGLETONS[0]
        digest = self.reports[group]['trials'][1][right]['profile_sha256']
        data = copy.deepcopy(self.measurements)
        data['profiles'][digest][key] = [0, 1, 1]
        with self.assertRaisesRegex(ValueError, 'one entry and one evaluation'):
            self.derive(data)

    def test_cname_completion_requires_the_independently_prescribed_packet_in_both_trials(self):
        for trial in range(2):
            reports = copy.deepcopy(self.reports)
            reports['extra']['trials'][trial]['allow']['outcome'][0] = '0000'
            with self.subTest(trial=trial), self.assertRaisesRegex(ValueError, 'fixed packet completion'):
                pairs.derive(ROOT, self.shared, self.measurements, reports, self.source, self.crosswalk)

    def test_reassigned_source_decision_cannot_inherit_a_pair(self):
        data = copy.deepcopy(self.shared)
        key = pairs.SINGLETONS[0][0]
        data['sites'][int(key.split('.')[0])]['source_review']['decision_id'] = 'ANOTHER-DECISION'
        with self.assertRaisesRegex(ValueError, 'source identity differs'):
            self.derive(shared=data)

    def test_duplicate_slot_and_reused_case_are_rejected(self):
        first = pairs.SINGLETONS[0]
        reused = (*first[:3], first[2], first[4])
        for definitions in ((first, first), (reused,)):
            with self.subTest(definitions=definitions), patch.object(pairs, 'SINGLETONS', definitions):
                with self.assertRaisesRegex(ValueError, 'reused slot or case'):
                    self.derive()

    def test_compounds_reconstruct_short_circuiting_without_changing_non_targets(self):
        data = self.derive()
        self.assertEqual(len(pairs.COMPOUNDS), 40)
        for definition in pairs.COMPOUNDS:
            key = definition[0]
            row = data['slots'][key]
            self.assertEqual(row['status'], 'candidate pair')
            self.assertEqual(row['pair']['rule'], 'unique-cause-compatible')
        for completion, operator, expected in (
            ('FTTT', 'and', ('F---', False)), ('TTTT', 'and', ('TTTT', True)),
            ('FFFF', 'or', ('FFFF', False)), ('FTFF', 'or', ('FT--', True)),
        ):
            self.assertEqual(pairs.decision_trace(completion, operator), expected)

    def test_a_missing_event_cannot_be_substituted_for_a_skipped_operand(self):
        definition = pairs.COMPOUNDS[0]
        key, _, operands, _, _, (group, case), _, _, _ = definition
        digest = self.reports[group]['trials'][0][case]['profile_sha256']
        for value in (None, [0, 0, 0], [1, 0, 1], [0, 0, 2]):
            data = copy.deepcopy(self.measurements)
            if value is None:
                data['profiles'][digest].pop(operands[1])
            else:
                data['profiles'][digest][operands[1]] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'isolated evaluated or skipped'):
                pairs.compound_pair(slots(self.shared), data, self.reports, definition)

    def test_changing_non_targets_and_claiming_an_evaluated_skip_are_rejected(self):
        definition = list(pairs.COMPOUNDS[0])
        for index, value, reason in (
            (7, ('FF', 'TT'), 'fixed non-target'),
            (6, ('FF', 'TF'), 'short-circuit trace'),
            (6, ('FF', '-F'), 'evaluated target'),
        ):
            changed = list(definition)
            changed[index] = value
            with self.subTest(index=index, value=value), self.assertRaisesRegex(ValueError, reason):
                pairs.compound_pair(slots(self.shared), self.measurements, self.reports, changed)

    def test_operands_from_different_compiled_copies_cannot_form_one_decision(self):
        shared = copy.deepcopy(self.shared)
        shared['sites'][2]['occurrences'][0]['compiled_occurrence'] = 'another-compiled-copy'
        with self.assertRaisesRegex(ValueError, 'compiled identity differs'):
            pairs.compound_pair(slots(shared), self.measurements, self.reports, pairs.COMPOUNDS[0])

    def test_a_compound_cannot_credit_an_already_credited_singleton(self):
        changed = list(pairs.COMPOUNDS[0])
        changed[0] = pairs.SINGLETONS[0][0]
        with patch.object(pairs, 'COMPOUNDS', (changed,)):
            with self.assertRaisesRegex(ValueError, 'credited twice'):
                self.derive()

    def test_constructor_pairs_require_all_three_source_order_controls(self):
        digest = self.reports['matrix']['trials'][0]['native-good']['profile_sha256']
        for key in ('50.0', '53.0', '72.0'):
            data = copy.deepcopy(self.measurements)
            data['profiles'][digest][key] = [0, 1, 1]
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'invocation order is unproven'):
                pairs.constructor_pairs(slots(self.shared), data, self.reports)
        result = pairs.constructor_pairs(slots(self.shared), self.measurements, self.reports)
        self.assertEqual(set(result), {'50.0', '53.0', '72.0'})

    def test_cli_loop_pairs_require_both_exact_source_order_sequences(self):
        for key in ('554.0', '669.0'):
            for trial in range(2):
                digest = self.reports['cli']['trials'][trial]['base']['profile_sha256']
                for mutation in ('missing', 'no-false', 'no-true', 'second-entry', 'changed-count'):
                    data = copy.deepcopy(self.measurements)
                    counts = data['profiles'][digest]
                    if mutation == 'missing':
                        counts.pop(key)
                    elif mutation == 'no-false':
                        counts[key][1] = 0
                    elif mutation == 'no-true':
                        counts[key][0] = 0
                    elif mutation == 'second-entry':
                        counts[key][2] = 2
                    else:
                        counts[key][0] += 1
                    with self.subTest(key=key, trial=trial, mutation=mutation), self.assertRaisesRegex(ValueError, 'invocation sequence'):
                        pairs.cli_loop_pairs(slots(self.shared), data, self.reports)

    def test_nested_pairs_reconstruct_from_the_complete_source_formula(self):
        data = self.derive()
        self.assertEqual(len(pairs.NESTED), 19)
        for definition in pairs.NESTED:
            pair = data['slots'][definition[0]]['pair']
            self.assertIn('source_formula', pair)
            self.assertTrue(pair['source_fact'].endswith(':if_condition'))
            self.assertEqual(pair['rule'], 'unique-cause-compatible')

    def test_nested_skips_require_actual_entries_and_evaluation_totals_in_both_trials(self):
        definition = pairs.NESTED[0]
        key = definition[2][1]
        for trial in range(2):
            digest = self.reports['cli']['trials'][trial]['udp-peer']['profile_sha256']
            for value in (None, [0, 0, 0], [0, 1, 1], [1, 0, 1], [0, 0, 2]):
                data = copy.deepcopy(self.measurements)
                if value is None:
                    data['profiles'][digest].pop(key)
                else:
                    data['profiles'][digest][key] = value
                with self.subTest(trial=trial, value=value), self.assertRaisesRegex(ValueError, 'isolated evaluated or skipped'):
                    pairs.nested_pair(slots(self.shared), data, self.reports, self.source, self.crosswalk, definition)

    def test_nested_non_targets_and_skipped_targets_cannot_establish_independence(self):
        definition = list(pairs.NESTED[0])
        definition[5] = (definition[5][0], 'TTT'+'F'*9)
        with self.assertRaisesRegex(ValueError, 'changes a non-target'):
            pairs.nested_pair(slots(self.shared), self.measurements, self.reports, self.source, self.crosswalk, definition)
        definition = list(pairs.NESTED[1])
        definition[5] = ('F'*12, 'FFT'+'F'*9)
        with self.assertRaisesRegex(ValueError, 'target was skipped'):
            pairs.nested_pair(slots(self.shared), self.measurements, self.reports, self.source, self.crosswalk, definition)

    def test_nested_source_classification_and_slot_uniqueness_are_required(self):
        known = copy.deepcopy(slots(self.shared))
        known['610.0'][0]['source_review']['decision_id'] = 'another-decision'
        with self.assertRaisesRegex(ValueError, 'source classification'):
            pairs.nested_pair(known, self.measurements, self.reports, self.source, self.crosswalk, pairs.NESTED[0])
        with patch.object(pairs, 'NESTED', (pairs.NESTED[0], pairs.NESTED[0])):
            with self.assertRaisesRegex(ValueError, 'slot credited twice'):
                self.derive()

    def test_nested_skipped_completions_are_bound_to_actual_fixture_options(self):
        cases = copy.deepcopy(cli_pairs.CASES)
        cases['native/legacy-peer']['options'].extend(('--ecs-max-v4', '16'))
        with patch.object(cli_pairs, 'CASES', cases), self.assertRaisesRegex(ValueError, 'fixed-input completion'):
            self.derive()

    def test_an_earlier_rejection_cannot_supply_a_later_condition_pair(self):
        definition = ('625.0', 'CLI-RESOLVER-LIMIT-DEPENDENCY',
                      tuple(f'{index}.0' for index in range(625, 631)),
                      ('cli', 'native/legacy-active'), ('cli', 'limits/active-missing'),
                      ('FTFFTT', 'TTFFTT'),
                      'The fixed inputs differ only at native-mode eligibility for this later guard.')
        cli_pairs.validate_completion(definition)
        with self.assertRaisesRegex(ValueError, 'isolated evaluated or skipped'):
            pairs.nested_pair(slots(self.shared), self.measurements, self.reports,
                              self.source, self.crosswalk, definition)

    def test_nested_listener_and_unknown_predicate_completions_fail_closed(self):
        cases = copy.deepcopy(cli_pairs.CASES)
        cases['timeout/no-listener']['listener'] = 'dns'
        with patch.object(cli_pairs, 'CASES', cases), self.assertRaisesRegex(ValueError, 'fixed-input completion'):
            self.derive()
        with self.assertRaisesRegex(ValueError, 'unsupported input predicate'):
            cli_pairs.argument_completion(('unknown',), 'base')

    def test_completion_option_positions_distinguish_values_and_reject_invalid_grammar(self):
        cases = copy.deepcopy(cli_pairs.CASES)
        cases['native/legacy-peer']['options'].extend(('--forwarding-ca', '--ecs-max-v4'))
        with patch.object(cli_pairs, 'CASES', cases):
            self.assertEqual(cli_pairs.argument_completion(('613.0', '617.0'), 'native/legacy-peer'), 'TF')
        for options in (['--unmodelled', 'value'], ['--forwarding-ca'],
                        ['--resolver-config', '@resolver', '--resolver-config', '@resolver']):
            cases = copy.deepcopy(cli_pairs.CASES)
            cases['base']['options'] = options
            with self.subTest(options=options), patch.object(cli_pairs, 'CASES', cases), self.assertRaisesRegex(ValueError, 'fixed-input option'):
                cli_pairs.argument_completion(('610.0',), 'base')
