"""Reject incorrect EDE copy attribution, incomplete traces and pair claims."""

import copy
import json
import unittest

import s03_ede_observer as proof

from archived_s03_fixture import archived_root


ROOT = archived_root()


class EdeObserverControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        read = lambda name: json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())
        cls.base, cls.shared, cls.source, cls.crosswalk, cls.report = (read(name) for name in
            ('map', 'shared-inventory', 'source-syntax', 'source-crosswalk', 'ede-options'))

    def check(self, data):
        return proof.validate(ROOT, self.base, self.shared, self.source, self.crosswalk, data)

    def test_both_code_copies_have_separate_length_pairs(self):
        self.assertEqual(self.check(self.report), dict(retain_entries=20, normal_returns=20, callbacks=20,
            prefix=16, compact=4, length_true=8, length_false=8, length_skipped=4))
        self.assertEqual(set(self.report['length_pairs']), {'prefix', 'compact'})
        self.assertIsNone(self.report['aggregate_pattern_credit'])

    def test_source_executable_scope_or_unsupported_credit_cannot_change(self):
        for field, value in (('binary_sha256', '0' * 64), ('review_status', 'approved'),
                             ('aggregate_pattern_credit', True), ('release_denominator', 5),
                             ('release_coverage_percent', 100), ('previous_profiles_used_as_copy_observations', ['old']),
                             ('accepted_infeasibility', True)):
            data = copy.deepcopy(self.report)
            data[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'inputs or scope'):
                self.check(data)

    def test_changed_llvm_or_missing_tool_identity_is_rejected(self):
        for mutation in ('llvm', 'missing', 'invalid'):
            data = copy.deepcopy(self.report)
            if mutation == 'llvm':
                data['tools']['llvm-cov']['sha256'] = '0' * 64
            elif mutation == 'missing':
                del data['tools']['gdb']
            else:
                data['tools']['objdump']['sha256'] = ''
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'identity'):
                self.check(data)

    def test_predicate_instructions_and_each_copy_are_bound(self):
        for mutation in ('instruction', 'copy', 'size', 'points', 'linked'):
            data = copy.deepcopy(self.report)
            mapping = data['mapping']
            if mutation == 'instruction':
                mapping['copies']['prefix'][1][1] = 'cmpw $0xe,-0x28(%r15)'
            elif mutation == 'copy':
                mapping['copies']['compact'] = mapping['copies']['prefix']
            elif mutation == 'size':
                mapping['size'] = float(mapping['size'])
            elif mutation == 'points':
                mapping['points']['compact'] += 1
            else:
                mapping['linked']['blocks'][0][1] += 1
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'mapping differs'):
                self.check(data)

    def test_source_closure_macro_formula_and_guard_cannot_be_substituted(self):
        for label in ('closure', 'macro', 'expression'):
            data = copy.deepcopy(self.report)
            data['source_bound'][label]['source_sha256'] = '0' * 64
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'source bound'):
                self.check(data)

    def test_missing_duplicate_or_reordered_callback_is_rejected(self):
        for mutation in ('missing', 'duplicate', 'index', 'phase'):
            data = copy.deepcopy(self.report)
            events = data['trials'][0]['compact-valid']['observed']['trace']['events']
            if mutation == 'missing':
                events.pop(2)
            elif mutation == 'duplicate':
                events.insert(2, copy.deepcopy(events[1]))
            elif mutation == 'index':
                events[2]['input_index'] = 0
            else:
                events[2]['kind'], events[2]['offset'] = 'prefix', proof.POINTS['prefix']
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'callback|copy'):
                self.check(data)

    def test_wrong_tuple_payload_variant_or_numeric_boolean_is_rejected(self):
        for field, value in (('payload', '0000'), ('option_code', 16), ('unknown', 1), ('capacity', '0x0000000000000000')):
            data = copy.deepcopy(self.report)
            data['trials'][0]['valid']['observed']['trace']['events'][0]['options'][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(data)

    def test_incomplete_invocation_wrong_thread_or_unchecked_code_is_rejected(self):
        for mutation in ('return', 'thread', 'checks', 'software'):
            data = copy.deepcopy(self.report)
            trace = data['trials'][0]['valid']['observed']['trace']
            if mutation == 'return':
                trace['events'].pop()
            elif mutation == 'thread':
                trace['events'][1]['thread'] = 1
            elif mutation == 'checks':
                trace['code_checks'] -= 1
            else:
                trace['breakpoint_kind'] = 'software'
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_retained_state_must_match_the_observed_predicate(self):
        data = copy.deepcopy(self.report)
        events = data['trials'][0]['short']['observed']['trace']['events']
        events[2]['options'] = copy.deepcopy(events[0]['options'])
        with self.assertRaisesRegex(ValueError, 'retained state'):
            self.check(data)

    def test_raw_counter_signals_cannot_be_swapped_or_invented(self):
        for label in ('observed', 'control'):
            data = copy.deepcopy(self.report)
            data['trials'][0]['short'][label]['counts']['375.0'] = [0, 1, 1]
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'raw callback counters'):
                self.check(data)

    def test_profiles_cannot_be_reused_and_ordinary_runs_get_no_coverage(self):
        for mutation in ('reuse', 'ordinary', 'record'):
            data = copy.deepcopy(self.report)
            row = data['trials'][0]['valid']
            if mutation == 'reuse':
                row['control']['profile_sha256'] = row['observed']['profile_sha256']
            elif mutation == 'ordinary':
                row['ordinary']['profile_sha256'] = row['observed']['profile_sha256']
            else:
                row['observed']['record'][1] = 5.0
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_wire_peer_work_quiet_window_and_application_verdict_are_independent(self):
        for field, value in (('response_hex', '00'), ('peer_queries', []), ('observation_window_ms', 0), ('exit', False)):
            data = copy.deepcopy(self.report)
            data['trials'][0]['valid']['control']['outcome'][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'application'):
                self.check(data)

    def test_one_copy_cannot_borrow_the_other_copys_pair(self):
        data = copy.deepcopy(self.report)
        data['length_pairs']['compact'] = copy.deepcopy(data['length_pairs']['prefix'])
        with self.assertRaisesRegex(ValueError, 'compiled-copy pairs'):
            self.check(data)

    def test_checksum_rejection_must_precede_application_startup(self):
        for field, value in (('exit', 0), ('trace_present', True), ('profile_present', True),
                             ('readiness_seen', True), ('category', 'unrelated error')):
            data = copy.deepcopy(self.report)
            data['controls'][0][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'checksum control'):
                self.check(data)


if __name__ == '__main__':
    unittest.main()
