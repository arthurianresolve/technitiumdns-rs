"""Do not confuse an aggregate pattern result with separate implicit conditions."""

import copy
import json
import unittest

from s03_slice_patterns import ir_structure, validate
from verify_current_transport import ROOT


class SliceObserverControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = json.loads((ROOT/'evidence/s03/current/map.json').read_bytes())
        cls.data = json.loads((ROOT/'evidence/s03/current/slice-patterns.json').read_bytes())

    def check(self, data):
        return validate(ROOT, self.base, data)

    def test_equal_aggregate_results_retain_distinct_length_and_variant_observations(self):
        self.assertEqual(self.check(self.data), 20)
        for trial in self.data['trials']:
            wrong_variant, wrong_length = (trial[case]['counts'] for case in ('single-other', 'two-subnets'))
            self.assertEqual(wrong_variant['pattern'], wrong_length['pattern'])
            self.assertNotEqual(wrong_variant['length'], wrong_length['length'])
            self.assertEqual(wrong_variant['variant'], [0, 1, 1])
            self.assertEqual(wrong_length['variant'], [0, 0, 1])
        self.assertIsNone(self.data['daemon_implicit_conditions'])
        self.assertIsNone(self.data['daemon_coverage_credit'])

    def test_changed_tools_inputs_flags_and_coverage_or_approval_claims_fail(self):
        for field, value in (('compiler', 'another compiler'), ('stable_compiler', 'rustc unknown'),
                             ('inputs', {}), ('flags', []), ('instrumentation', []), ('nightly_emit', []),
                             ('llvm_cov_sha256', '0'*64), ('llvm_profdata_sha256', '0'*64),
                             ('daemon_binary_sha256', '0'*64), ('review_status', 'approved'),
                             ('scope_status', 'all slice patterns qualified'), ('release_denominator', 0),
                             ('release_coverage_percent', 100), ('daemon_implicit_conditions', []),
                             ('daemon_coverage_credit', 1)):
            data = copy.deepcopy(self.data)
            data[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'provenance or qualification'):
                self.check(data)

    def test_erased_skips_missing_counts_and_boolean_numbers_fail(self):
        for value in (None, [0, 1, 1], [1, 0, 1], [0, 0, 0], [False, False, True]):
            data = copy.deepcopy(self.data)
            data['trials'][1]['two-subnets']['counts']['variant'] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'aggregate, separate or skipped'):
                self.check(data)

    def test_cases_trials_profiles_and_both_build_outcomes_are_checked(self):
        for mutation in ('case', 'trial', 'profile', 'ordinary', 'outcome', 'boolean exit'):
            data = copy.deepcopy(self.data)
            if mutation == 'case':
                data['trials'][1].pop('single-other')
            elif mutation == 'trial':
                data['trials'].pop()
            elif mutation == 'profile':
                data['trials'][1]['empty']['profile_sha256'] = data['trials'][0]['empty']['profile_sha256']
            elif mutation == 'boolean exit':
                data['trials'][1]['empty']['ordinary']['exit'] = False
            else:
                data['trials'][1]['empty'][mutation]['stdout'] = 'wrong\n'
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_function_spans_branch_indices_raw_records_and_builds_cannot_alias(self):
        for mutation in ('span', 'index', 'symbol', 'counter', 'cfg', 'build'):
            data = copy.deepcopy(self.data)
            if mutation == 'span':
                data['sites']['pattern']['span'] = data['sites']['variant']['span']
            elif mutation == 'index':
                data['sites']['length']['branch_index'] = True
            elif mutation == 'symbol':
                data['sites']['pattern']['symbol'] = data['sites']['variant']['symbol']
            elif mutation == 'counter':
                data['records']['pattern_shape']['counters'] = 3
            elif mutation == 'cfg':
                data['records']['pattern_shape']['cfg'] = '0x0000000000000000'
            else:
                data['ordinary_sha256'] = data['binary_sha256']
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_lost_implicit_guards_and_counter_observability_cannot_be_hidden(self):
        for field, value in (('conditional_branches', 1), ('counter_updates', 3), ('length_equals_one', False),
                             ('sequential_guards', False), ('shared_failure_destination', 1)):
            data = copy.deepcopy(self.data)
            data['pattern_ir']['structure'][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'implicit control flow'):
                self.check(data)


IR = '''define i32 @probe(ptr %options.0, i64 %options.1) {
start:
  %entry = atomicrmw add ptr @__profc_probe, i64 1 monotonic, align 8
  %length = icmp eq i64 %options.1, 1
  br i1 %length, label %variant, label %failure
variant:
  %tag = load i8, ptr %options.0
  %other = trunc i8 %tag to i1
  br i1 %other, label %failure, label %success
success:
  %accepted = atomicrmw add ptr getelementptr (i8, ptr @__profc_probe, i64 8), i64 1 monotonic, align 8
  br label %failure
failure:
  ret i32 0
}
'''


class SliceIrControls(unittest.TestCase):
    def test_two_sequential_implicit_guards_share_only_entry_and_success_counters(self):
        self.assertEqual(ir_structure(IR, 'probe')['conditional_branches'], 2)
        self.assertEqual(ir_structure(IR, 'probe')['counter_updates'], 2)

    def test_missing_duplicate_truncated_or_misowned_functions_fail(self):
        for text, symbol in ((IR, 'missing'), (IR+IR, 'probe'), (IR[:-2], 'probe'),
                             (IR.replace('@__profc_probe', '@__profc_other'), 'probe')):
            with self.subTest(symbol=symbol), self.assertRaises(ValueError):
                ir_structure(text, symbol)

    def test_lost_guards_changed_length_hoisting_and_extra_counter_edges_fail(self):
        for old, new in (('br i1 %other', 'br i8 %other'), ('icmp eq i64 %options.1, 1', 'icmp eq i64 %options.1, 2'),
                         ('label %variant, label %failure', 'label %success, label %failure'),
                         ('label %failure, label %success', 'label %start, label %success'),
                         ('success:\n', 'success:\n  %extra = atomicrmw add ptr @__profc_probe, i64 1 monotonic\n')):
            with self.subTest(old=old), self.assertRaises(ValueError):
                ir_structure(IR.replace(old, new), 'probe')
