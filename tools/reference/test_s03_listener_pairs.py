"""Constrain listener-loop attribution to its fixed array and completed cases."""

import copy
import json
import unittest

from s03_listener_pairs import KEY, PATH, derive, source_bound
from s03_shared_measurements import SUPPLEMENTS
from s03_shared_pairs import case_id
from s03_candidate_sources import validate_shared_candidate_sources
from verify_current_transport import GROUPS
from archived_s03_fixture import archived_root

from verify_s03_matrix import slots


ROOT = archived_root()


def read(name):
    return json.loads((ROOT/f'evidence/s03/current/{name}.json').read_bytes())


class ListenerIterationControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source, cls.crosswalk = read('source-syntax'), read('source-crosswalk')
        cls.shared, cls.measurements = read('shared-inventory'), read('shared-measurements')
        cls.known = slots(cls.shared)
        cls.reports = {name: read(name) for name in (*GROUPS, *SUPPLEMENTS)}

    def build(self, source=None, measurements=None, reports=None):
        return derive(ROOT, source or self.source, self.crosswalk, self.known,
                      measurements or self.measurements, reports or self.reports, case_id)

    def test_second_actual_iteration_has_opposite_verdicts_in_both_trials(self):
        pair = self.build()[KEY]
        self.assertEqual(pair['ordered_loop_bound']['order'], ['DoH3', 'DoQ'])
        self.assertEqual(pair['ordered_loop_bound']['selected_iteration'], 1)
        for endpoint, verdict in zip(pair['endpoints'], (False, True), strict=True):
            self.assertEqual(len(endpoint['observations']), 2)
            self.assertTrue(all(row['iteration'] == 1 and row['decision'] is verdict
                                for row in endpoint['observations']))

    def test_incomplete_extra_mixed_or_boolean_counts_do_not_identify_the_iteration(self):
        for counts in ([1, 0, 1], [1, 2, 1], [2, 0, 1], [1, 1, 2], [True, 1, 1], [0, 2, 1]):
            measurements = copy.deepcopy(self.measurements)
            digest = self.reports['matrix']['trials'][0]['doq-good']['profile_sha256']
            measurements['profiles'][digest][KEY] = counts
            with self.subTest(counts=counts), self.assertRaisesRegex(ValueError, 'complete two-iteration'):
                self.build(measurements=measurements)

    def test_wrong_outcome_stimulus_inputs_and_reused_profile_fail(self):
        for mutation in ('outcome', 'boolean exit', 'boolean work', 'inputs', 'profile'):
            reports = copy.deepcopy(self.reports)
            matrix = reports['matrix']
            if mutation == 'outcome':
                matrix['trials'][1]['doq-good']['outcome'] = [0, 'silent', '', 0]
            elif mutation.startswith('boolean'):
                matrix['trials'][1]['doq-good']['outcome'][0 if mutation == 'boolean exit' else 3] = False
            elif mutation == 'inputs':
                matrix['inputs']['tools/decision-coverage/s03_matrix.py'] = '0'*64
            else:
                matrix['trials'][1]['doq-good']['profile_sha256'] = matrix['trials'][0]['doq-good']['profile_sha256']
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.build(reports=reports)

    def test_both_trials_are_required(self):
        reports = copy.deepcopy(self.reports)
        reports['matrix']['trials'].pop()
        with self.assertRaisesRegex(ValueError, 'both trials'):
            self.build(reports=reports)

    def test_missing_nested_or_differently_constructed_loop_fails(self):
        for mutation in ('missing', 'nested', 'construct'):
            source = copy.deepcopy(self.source)
            rows = source['files'][PATH]['records']
            loop = next(row for row in rows if row['kind'] == 'repeat_region'
                        and row['location']['span'][0] == 155)
            if mutation == 'missing':
                rows.remove(loop)
            elif mutation == 'nested':
                rows.append(dict(loop, id='synthetic-nested-loop'))
            else:
                loop['detail']['construct'] = 'while'
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'context|ownership'):
                self.build(source=source)

    def test_altered_region_digest_or_body_owner_fails(self):
        for mutation in ('digest', 'name', 'async'):
            source = copy.deepcopy(self.source)
            body = next(row for row in source['files'][PATH]['records'] if row['kind'] == 'function_body'
                        and row['detail']['name'] == 'bind')
            if mutation == 'digest':
                body['source_sha256'] = '0'*64
            elif mutation == 'name':
                body['detail']['name'] = 'different'
            else:
                body['detail']['asynchronous'] = False
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'region|ownership'):
                self.build(source=source)

    def test_opaque_or_unresolved_guard_context_fails(self):
        for kind in ('closure', 'async_block', 'macro', 'unparsed_expression'):
            source = copy.deepcopy(self.source)
            rows = source['files'][PATH]['records']
            loop = next(row for row in rows if row['kind'] == 'repeat_region'
                        and row['location']['span'][0] == 155)
            rows.append(dict(id='synthetic-'+kind, kind=kind, location=loop['location']))
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'unresolved execution'):
                self.build(source=source)

    def test_bound_cannot_be_moved_to_another_slot_or_compiled_function(self):
        with self.assertRaisesRegex(ValueError, 'another slot'):
            source_bound(ROOT, self.source, self.crosswalk, self.known, '514.0')
        known = copy.deepcopy(self.known)
        known[KEY][1]['compiled_occurrence'] = '_Rsynthetic_other_function'
        with self.assertRaisesRegex(ValueError, 'compiled owner'):
            source_bound(ROOT, self.source, self.crosswalk, known, KEY)

    def test_candidate_source_verifier_rederives_the_exact_loop_bound(self):
        pairs = read('shared-pairs')
        pairs['slots'][KEY]['pair']['ordered_loop_bound']['iterations'] = 3
        with self.assertRaisesRegex(ValueError, 'ordered listener source region'):
            validate_shared_candidate_sources(self.source, self.shared, self.crosswalk, pairs, root=ROOT)

    def test_nested_patterns_cannot_borrow_the_listener_some_observer(self):
        source = copy.deepcopy(self.source)
        bound = source_bound(ROOT, source, self.crosswalk, self.known, KEY)
        pattern = next(row for row in source['files'][PATH]['records'] if row['id'] == bound['pattern'])
        pattern['detail']['shape']['children'][0]['children'] = [copy.deepcopy(pattern['detail']['shape']['children'][0])]
        with self.assertRaisesRegex(ValueError, 'simple Some shape'):
            self.build(source=source)
