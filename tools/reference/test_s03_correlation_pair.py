"""Reject attribution when the caller or any helper-bound premise is missing."""

import copy
import json
import unittest
from unittest.mock import patch

import s03_correlation_pair as proof
from s03_shared_pairs import case_id
from s03_candidate_sources import validate_shared_candidate_sources
from archived_s03_fixture import archived_root

from verify_s03_matrix import slots


ROOT = archived_root()


def read(name):
    return json.loads((ROOT/f'evidence/s03/current/{name}.json').read_bytes())


class CorrelationCallControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source, cls.crosswalk = read('source-syntax'), read('source-crosswalk')
        cls.shared, cls.measurements = read('shared-inventory'), read('shared-measurements')
        cls.known = slots(cls.shared)
        cls.reports = {'upstreams': read('upstreams')}

    def build(self, *, source=None, measurements=None, reports=None):
        return proof.derive(ROOT, source or self.source, self.crosswalk, self.known,
                            measurements or self.measurements, reports or self.reports, case_id)

    def digest(self, trial=0, case='tls/wrong'):
        return self.reports['upstreams']['trials'][trial][case]['profile_sha256']

    def test_exact_caller_identifies_the_actual_false_call_among_mixed_helper_entries(self):
        pair = self.build()[proof.KEY]
        self.assertEqual(pair['caller_bound']['caller_slot'], '15.1')
        self.assertEqual(pair['caller_bound']['maximum_evaluations_per_helper_entry'], 1)
        self.assertEqual(pair['operands'], list(proof.OPERANDS))
        for endpoint, trace in zip(pair['endpoints'], ('TTTTT', 'TTTTF'), strict=True):
            self.assertEqual(len(endpoint['observations']), 2)
            for row in endpoint['observations']:
                self.assertEqual(row['states'], trace)
                self.assertEqual(row['logical_completion'], trace)
        for row in pair['endpoints'][1]['observations']:
            self.assertEqual(row['caller_counts'], [0, 1, 1])
            self.assertEqual(row['helper_counts'][proof.KEY], [2, 2, 4])

    def test_each_non_target_must_be_true_once_in_every_entry_in_both_trials(self):
        for trial in range(2):
            for key in proof.OPERANDS[:-1]:
                measurements = copy.deepcopy(self.measurements)
                measurements['profiles'][self.digest(trial)][key] = [3, 1, 4]
                with self.subTest(trial=trial, key=key), self.assertRaisesRegex(ValueError, 'non-targets'):
                    self.build(measurements=measurements)

    def test_skipped_extra_aliased_or_boolean_helper_observations_fail(self):
        for value in (None, [0, 0, 4], [4, 0, 5], [True, 0, 4], [4, 1, 4]):
            measurements = copy.deepcopy(self.measurements)
            measurements['profiles'][self.digest()]['364.0'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.build(measurements=measurements)

    def test_target_total_and_observed_caller_verdict_must_reconcile(self):
        for case, value in (('tls/wrong', [3, 0, 4]), ('tls/wrong', [4, 0, 4]),
                            ('tls/default', [0, 10, 10]), ('tls/wrong', [2, 2, True])):
            measurements = copy.deepcopy(self.measurements)
            measurements['profiles'][self.digest(case=case)][proof.KEY] = value
            with self.subTest(case=case, value=value), self.assertRaises(ValueError):
                self.build(measurements=measurements)

    def test_caller_requires_exactly_one_actual_entry_and_evaluation(self):
        for value in (None, [0, 0, 1], [0, 2, 1], [0, 1, 2], [0, True, True], [1, 0, 1]):
            reports = copy.deepcopy(self.reports)
            reports['upstreams']['trials'][0]['tls/wrong']['counts'][proof.CALLER] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'one caller entry'):
                self.build(reports=reports)

    def test_application_inputs_profile_uniqueness_and_both_trials_are_required(self):
        for mutation in ('inputs', 'outcome', 'boolean work', 'profile', 'trial'):
            reports = copy.deepcopy(self.reports)
            report = reports['upstreams']
            if mutation == 'inputs':
                report['inputs'] = {}
            elif mutation == 'outcome':
                report['trials'][1]['tls/wrong']['outcome']['replies'] = []
            elif mutation == 'boolean work':
                report['trials'][1]['tls/wrong']['outcome']['requests'] = True
            elif mutation == 'profile':
                report['trials'][1]['tls/wrong']['profile_sha256'] = self.digest()
            else:
                report['trials'].pop()
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.build(reports=reports)

    def test_helper_and_caller_bodies_have_exact_reviewed_ownership_and_content(self):
        for path, name in ((proof.HELPER_PATH, 'is_answer_to'), (proof.CALLER_PATH, 'tls_exchange')):
            for mutation in ('name', 'async', 'digest', 'missing'):
                source = copy.deepcopy(self.source)
                rows = source['files'][path]['records']
                body = next(row for row in rows if row['kind'] == 'function_body' and row['detail']['name'] == name)
                if mutation == 'name':
                    body['detail']['name'] = 'another_function'
                elif mutation == 'async':
                    body['detail']['asynchronous'] = not body['detail']['asynchronous']
                elif mutation == 'digest':
                    body['source_sha256'] = '0'*64
                else:
                    rows.remove(body)
                with self.subTest(path=path, mutation=mutation), self.assertRaisesRegex(ValueError, 'function'):
                    self.build(source=source)

    def test_repeated_and_opaque_contexts_do_not_supply_a_call_bound(self):
        for path, name in ((proof.HELPER_PATH, 'is_answer_to'), (proof.CALLER_PATH, 'tls_exchange')):
            for kind in ('repeat_region', 'closure', 'async_block', 'macro', 'unparsed_expression'):
                source = copy.deepcopy(self.source)
                rows = source['files'][path]['records']
                body = next(row for row in rows if row['kind'] == 'function_body' and row['detail']['name'] == name)
                rows.append(dict(id='synthetic-'+kind, kind=kind, location=body['location']))
                with self.subTest(path=path, kind=kind), self.assertRaisesRegex(ValueError, 'repeated or opaque'):
                    self.build(source=source)

    def test_non_returning_or_changed_helper_formula_does_not_determine_the_caller(self):
        for mutation in ('kind', 'operator'):
            source = copy.deepcopy(self.source)
            returned = next(row for row in source['files'][proof.HELPER_PATH]['records']
                            if row['kind'] == 'boolean_return' and row['location']['span'][0] == 398)
            if mutation == 'kind':
                returned['kind'] = 'if_condition'
            else:
                returned['detail']['node']['op'] = 'or'
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'return value|complete helper AND'):
                self.build(source=source)

    def test_call_bound_is_not_reassignable_to_a_different_predicate_or_caller(self):
        with self.assertRaisesRegex(ValueError, 'another condition'):
            proof.source_bound(ROOT, self.source, self.crosswalk, self.known, '367.0')
        with patch.object(proof, 'CALLER', '16.1'), self.assertRaisesRegex(ValueError, 'caller compiled ownership'):
            self.build()
        known = copy.deepcopy(self.known)
        known['364.0'][1]['compiled_occurrence'] = 'another12is_answer_to'
        with self.assertRaisesRegex(ValueError, 'compiled function copies'):
            proof.source_bound(ROOT, self.source, self.crosswalk, known, proof.KEY)

    def test_candidate_source_verifier_requires_the_exact_caller_bound(self):
        for mutation in ('missing', 'caller slot', 'helper bound'):
            pairs = read('shared-pairs')
            pair = pairs['slots'][proof.KEY]['pair']
            if mutation == 'missing':
                pair.pop('caller_bound')
            elif mutation == 'caller slot':
                pair['caller_bound']['caller_slot'] = '15.0'
            else:
                pair['caller_bound']['maximum_evaluations_per_helper_entry'] = 2
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'caller source bound'):
                validate_shared_candidate_sources(self.source, self.shared, self.crosswalk, pairs, root=ROOT)
