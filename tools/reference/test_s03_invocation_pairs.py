"""Constrain repeated-call attribution to homogeneous, source-bounded entries."""

import copy
import json
import unittest

from s03_invocation_pairs import DEFINITIONS, derive, pair, source_bound
from s03_shared_measurements import SUPPLEMENTS
from s03_shared_pairs import case_id
from verify_current_transport import GROUPS
from archived_s03_fixture import archived_root

from verify_s03_matrix import slots


ROOT = archived_root()


def read(name):
    return json.loads((ROOT / 'evidence/s03/current' / (name+'.json')).read_bytes())


class InvocationControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source, cls.crosswalk = read('source-syntax'), read('source-crosswalk')
        cls.known, cls.measurements = slots(read('shared-inventory')), read('shared-measurements')
        cls.reports = {group: read(group) for group in (*GROUPS, *SUPPLEMENTS)}

    def build(self, measurements=None, source=None, definition=None):
        return pair(ROOT, source or self.source, self.crosswalk, self.known,
                    measurements or self.measurements, self.reports, definition or DEFINITIONS[0], case_id)

    def test_all_four_pairs_have_actual_first_entries_and_complete_source_bounds(self):
        result = derive(ROOT, self.source, self.crosswalk, self.known, self.measurements, self.reports, case_id)
        self.assertEqual(set(result), {'320.0', '333.0', '372.0', '398.0'})
        self.assertEqual(result['320.0']['endpoints'][0]['case_id'], 'S03-DEADLINE-TCP-EXPIRED')
        for value in result.values():
            self.assertEqual(value['source_bound']['maximum_evaluations_per_entry'], 1)
            self.assertIn('independent review pending', value['source_observer'])

    def test_missing_mixed_skipped_or_multiple_evaluations_do_not_identify_a_first_entry(self):
        key, _, _, _, (group, case), *_ = DEFINITIONS[0]
        for trial in range(2):
            digest = self.reports[group]['trials'][trial][case]['profile_sha256']
            for counts in (None, [1, 1, 2], [0, 0, 2], [3, 0, 2], [True, 0, 1], [0, 0, 0]):
                data = copy.deepcopy(self.measurements)
                if counts is None:
                    data['profiles'][digest].pop(key)
                else:
                    data['profiles'][digest][key] = counts
                with self.subTest(trial=trial, counts=counts), self.assertRaisesRegex(ValueError, 'every entry'):
                    self.build(data)

    def test_asynchronous_missing_or_misowned_function_bodies_do_not_supply_a_bound(self):
        for mutation in ('async', 'name', 'missing'):
            source = copy.deepcopy(self.source)
            rows = source['files']['crates/tdns-resolver/src/lib.rs']['records']
            body = next(row for row in rows if row['kind'] == 'function_body'
                        and row['detail']['name'] == 'cache_lookup_address')
            if mutation == 'async':
                body['detail']['asynchronous'] = True
            elif mutation == 'name':
                body['detail']['name'] = 'different'
            else:
                rows.remove(body)
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'function'):
                self.build(source=source)

    def test_repetition_closures_async_blocks_and_opaque_contexts_fail_closed(self):
        for kind in ('repeat_region', 'closure', 'async_block', 'macro', 'unparsed_expression'):
            source = copy.deepcopy(self.source)
            rows = source['files']['crates/tdns-resolver/src/lib.rs']['records']
            body = next(row for row in rows if row['kind'] == 'function_body'
                        and row['detail']['name'] == 'cache_lookup_address')
            rows.append(dict(id='synthetic-'+kind, kind=kind, location=body['location']))
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'repeat or has unresolved'):
                self.build(source=source)

    def test_trial_disagreement_and_unchanged_target_do_not_form_a_pair(self):
        key, _, _, _, (left_group, left), (right_group, right), _ = DEFINITIONS[0]
        data = copy.deepcopy(self.measurements)
        digest = self.reports[left_group]['trials'][1][left]['profile_sha256']
        data['profiles'][digest][key] = [0, 2, 2]
        with self.assertRaisesRegex(ValueError, 'trials disagree'):
            self.build(data)
        data = copy.deepcopy(self.measurements)
        for trial in range(2):
            digest = self.reports[right_group]['trials'][trial][right]['profile_sha256']
            data['profiles'][digest][key] = [2, 0, 2]
        with self.assertRaisesRegex(ValueError, 'target did not change'):
            self.build(data)

    def test_a_callers_function_count_cannot_replace_the_selected_helper_entry_count(self):
        known = copy.deepcopy(self.known)
        known['320.0'][1]['compiled_occurrence'] = 'another_caller_function'
        with self.assertRaisesRegex(ValueError, 'compiled function owner'):
            source_bound(ROOT, self.source, self.crosswalk, known, '320.0')

    def test_a_more_complex_shape_cannot_borrow_the_single_some_observer(self):
        source = copy.deepcopy(self.source)
        bound = source_bound(ROOT, source, self.crosswalk, self.known, '320.0')
        pattern = next(row for file in source['files'].values() for row in file['records'] if row['id'] == bound['pattern'])
        pattern['detail']['shape']['children'][0]['kind'] = 'constructor'
        with self.assertRaisesRegex(ValueError, 'simple Some shape'):
            self.build(source=source)
