"""Reject incorrect compiler claims, erased mixed observations and altered sites."""

import copy
import json
import unittest

from s03_option_patterns import validate
from verify_current_transport import ROOT


class OptionObserverControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = json.loads((ROOT / 'evidence/s03/current/map.json').read_bytes())
        cls.data = json.loads((ROOT / 'evidence/s03/current/option-patterns.json').read_bytes())

    def check(self, data):
        return validate(ROOT, self.base, data)

    def test_both_compilers_and_trials_retain_only_the_demonstrated_scope(self):
        self.assertEqual(self.check(self.data), 20)
        self.assertIsNone(self.data['release_denominator'])
        self.assertIsNone(self.data['release_coverage_percent'])

    def test_changed_compiler_inputs_flags_and_approval_claims_fail(self):
        for field, value in (('compiler', 'another compiler'), ('flags', []),
                             ('review_status', 'approved'), ('scope_status', 'all Rust patterns'),
                             ('release_denominator', 0), ('release_coverage_percent', 100)):
            data = copy.deepcopy(self.data)
            data[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(data)

    def test_missing_cases_and_reused_profiles_fail(self):
        for mutation in ('case', 'profile'):
            data = copy.deepcopy(self.data)
            if mutation == 'case':
                data['trials'][1].pop('mixed')
            else:
                data['trials'][1]['some']['profile_sha256'] = data['trials'][0]['some']['profile_sha256']
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_wrong_profdata_identity_and_aliased_builds_fail(self):
        data = copy.deepcopy(self.data)
        data['llvm_profdata_sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'identity or qualification'):
            self.check(data)
        data = copy.deepcopy(self.data)
        data['ordinary_sha256'] = data['binary_sha256']
        with self.assertRaisesRegex(ValueError, 'build identities alias'):
            self.check(data)

    def test_either_build_outcome_and_boolean_exit_codes_are_checked(self):
        for trial in range(2):
            for label in ('ordinary', 'outcome'):
                for field, value in (('stdout', 'wrong\n'), ('exit', False), ('stderr', 'error')):
                    data = copy.deepcopy(self.data)
                    data['trials'][trial]['some'][label][field] = value
                    with self.subTest(trial=trial, label=label, field=field), self.assertRaises(ValueError):
                        self.check(data)

    def test_mixed_entries_cannot_be_rewritten_as_homogeneous_or_boolean_counts(self):
        for counts in ([3, 0, 3], [0, 3, 3], [True, 1, 3], [2, 1, 0]):
            data = copy.deepcopy(self.data)
            data['trials'][0]['mixed']['counts']['let_value'] = counts
            with self.subTest(counts=counts), self.assertRaises(ValueError):
                self.check(data)

    def test_function_index_and_source_occurrence_cannot_be_reassigned(self):
        for mutation in ('function', 'index', 'span'):
            data = copy.deepcopy(self.data)
            site = data['sites']['let_value']
            if mutation == 'function':
                site['symbol'] = data['sites']['if_value']['symbol']
            elif mutation == 'index':
                site['branch_index'] = 1
            else:
                site['span'] = data['sites']['let_reference']['span']
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)
