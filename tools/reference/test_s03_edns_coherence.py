"""Controls for source-bound EDNS coupling and unsupported exclusion claims."""

import copy
import json
import unittest

import s03_edns_coherence as proof

from archived_s03_fixture import archived_root


ROOT = archived_root()


class EdnsCoherenceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        read = lambda name: json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())
        cls.source, cls.shared, cls.crosswalk, cls.report = (read(name) for name in
            ('source-syntax', 'shared-inventory', 'source-crosswalk', 'edns-coherence'))

    def check(self, data):
        return proof.validate(ROOT, self.source, self.shared, self.crosswalk, data)

    def test_complete_source_accounting_and_twenty_two_separate_process_witnesses(self):
        self.assertEqual(self.check(self.report), dict(production_bodies=81, fresh_processes=22,
            enumeration_processes=2, code_conversions_per_enumeration=65536,
            unknown_inserts_per_enumeration=65536, proposed_dispositions=3, daemon_pairs_added=0))

    def test_component_domain_permits_the_non_ede_operand_countermodel(self):
        a = self.report['trials'][0]['component/coherent-short']['observation']['component']
        b = self.report['trials'][0]['component/key-16-value-15']['observation']['component']
        self.assertFalse(a['non_ede'])
        self.assertTrue(b['non_ede'])
        self.assertEqual(a['negated_macro'], b['negated_macro'])
        self.assertNotEqual(a['retained'], b['retained'])
        self.assertTrue(a['coherent'])
        self.assertFalse(b['coherent'])

    def test_numeric_code_equality_does_not_replace_enum_identity(self):
        row = self.report['trials'][0]['component/alias-3']['observation']['component']
        self.assertEqual(row['key'], row['derived'])
        self.assertNotEqual(row['key_kind'], row['derived_kind'])
        self.assertFalse(row['coherent'])

    def test_key_coherence_cannot_approve_the_separate_subnet_constraint(self):
        data = copy.deepcopy(self.report)
        data['source_review']['subnet_status'] = 'all coherent values are typed Subnet'
        with self.assertRaisesRegex(ValueError, 'source review'):
            self.check(data)
        row = self.report['trials'][0]['component/all-codes']['observation']
        self.assertEqual(row['insert_key_mismatches'], [])
        self.assertEqual(row['subnet_variant_countermodels'], [8])

    def test_infeasibility_coverage_or_review_approval_cannot_be_fabricated(self):
        for field, value in (('accepted_infeasibility', True), ('daemon_pair_credit', ['373.0']),
                             ('release_denominator', 5), ('release_coverage_percent', 100),
                             ('review_status', 'approved'), ('assumptions', []), ('proposals', [])):
            data = copy.deepcopy(self.report)
            data[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'unsupported closure'):
                self.check(data)

    def test_changed_source_commit_scope_or_recorded_input_is_rejected(self):
        for field in ('source_commit', 'scope_status', 'inputs'):
            data = copy.deepcopy(self.report)
            if field == 'inputs':
                data['inputs'][proof.PROBE + '/src/main.rs'] = '0' * 64
            else:
                data[field] = 'changed'
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(data)

    def test_missing_stale_or_reclassified_body_is_rejected(self):
        for mutation in ('missing', 'hash', 'rule', 'roles'):
            data = copy.deepcopy(self.report)
            review = data['source_review']
            if mutation == 'missing':
                review['steps'].pop()
            elif mutation == 'hash':
                review['steps'][0]['body_sha256'] = '0' * 64
            elif mutation == 'rule':
                review['steps'][0]['key_preservation_rule'] = 'excluded'
            else:
                review['role_counts']['decode'] += 1
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'source review'):
                self.check(data)

    def test_dependency_anchor_or_mapped_ede_copy_cannot_be_substituted(self):
        for mutation in ('anchor', 'mapping', 'guard'):
            data = copy.deepcopy(self.report)
            review = data['source_review']
            if mutation == 'anchor':
                review['anchors'][0]['sha256'] = '0' * 64
            elif mutation == 'mapping':
                review['ede_mapping']['points']['compact'] += 1
            else:
                review['ede_bound']['guard'] = 'data.len() < 3'
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'source review'):
                self.check(data)

    def test_feature_msrv_or_dependency_configuration_is_bound(self):
        for mutation in ('feature', 'toolchain', 'lock'):
            data = copy.deepcopy(self.report)
            if mutation == 'feature':
                data['build_features']['hickory_proto'].append('__dnssec')
            elif mutation == 'toolchain':
                data['toolchain']['rustc'] = 'rustc 1.102.0-nightly'
            else:
                data['lock']['probe_only_packages'].append('unreviewed')
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_one_missing_trial_or_case_reopens_the_witness_set(self):
        for mutation in ('trial', 'case'):
            data = copy.deepcopy(self.report)
            if mutation == 'trial':
                data['trials'].pop()
            else:
                data['trials'][0].pop('api/padding')
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'trial|case set'):
                self.check(data)

    def test_partial_enumeration_or_missing_evidence_cannot_be_reported_as_zero(self):
        for field, value in (('decoded_codes', 65535), ('inserted_codes', 65535),
                             ('decoded_key_mismatches', None), ('insert_key_mismatches', [15]),
                             ('subnet_variant_countermodels', []), ('typed_nsid', 0)):
            data = copy.deepcopy(self.report)
            data['trials'][0]['component/all-codes']['observation'][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'witness assertion'):
                self.check(data)

    def test_component_model_is_not_allowed_to_invent_an_absent_payload_value(self):
        data = copy.deepcopy(self.report)
        data['trials'][0]['component/key-15-subnet']['observation']['component']['short'] = False
        with self.assertRaisesRegex(ValueError, 'witness assertion'):
            self.check(data)

    def test_changed_wire_filter_result_or_numeric_boolean_is_rejected(self):
        for mutation in ('wire', 'filter', 'numeric'):
            data = copy.deepcopy(self.report)
            row = data['trials'][0]['component/key-15-value-16']['observation']
            if mutation == 'wire':
                row['wire_hex'] = '00'
            elif mutation == 'filter':
                row['filtered_hex'] = row['wire_hex']
            else:
                row['component']['coherent'] = 0
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'witness assertion'):
                self.check(data)

    def test_api_error_cannot_be_replaced_by_success(self):
        data = copy.deepcopy(self.report)
        data['trials'][0]['api/reject-short-append']['observation']['error'] = None
        with self.assertRaisesRegex(ValueError, 'witness assertion'):
            self.check(data)

    def test_record_replacement_preserves_existing_ede_and_has_the_correct_source_role(self):
        row = self.report['trials'][0]['api/record-replacement']['observation']
        self.assertEqual(row['before_ede'], ['0008'])
        self.assertEqual(row['after_ede'], ['0008'])
        self.assertEqual(bytes.fromhex(row['wire_hex'])[6:8], b'\x00\x01')
        step, = [item for item in self.report['source_review']['steps']
                 if item['id'] == 'crates/tdns-wire/src/datagram.rs:18146-18339:function_body']
        self.assertEqual(step['role'], 'non-edns')


if __name__ == '__main__':
    unittest.main()
