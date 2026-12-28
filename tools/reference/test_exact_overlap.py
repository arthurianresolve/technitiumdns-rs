"""Controls for source eligibility, actual selection and request-dependent AD."""

import copy
import json
import struct
import unittest

from runtime_test_fixture import verify_routes
from exact_overlap_case import load_spec, query_wire, workload
from verify_exact_overlap import (
    FOLDER, compare_parents, validate, validate_cache, validate_original_cache,
    validate_queries, validate_replies, verify,
)


class ExactOverlapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = {role: json.loads((FOLDER / f'{role}-default.json').read_bytes())
                       for role in ('original', 'stock', 'observer')}
        cls.legacy = json.loads((FOLDER / 'original-legacy.json').read_bytes())

    def row(self, role='observer', kind='exact-plain', validating=True):
        return copy.deepcopy(next(r for r in self.records[role]['results'] if r['transport'] == 'udp' and
                                  r['family'] == 4 and r['validating'] is validating and
                                  r['kind'] == kind and r['repeat'] == 'a'))

    def spec(self, row):
        return workload(load_spec(), row['family'], row['kind'])

    def test_complete_matrix_and_both_independent_original_parents(self):
        self.assertEqual(verify(require_current=False), 1170)
        self.assertEqual(verify_routes(verify), 1170)
        result = compare_parents(self.legacy)
        self.assertEqual(result['exact_typed_replies'], 80)
        self.assertEqual(result['overlap_wire_replies'], 6)
        self.assertIn('no historical client wire hashes', result['exact_parent'])

    def test_original_cold_ad_and_ad_requested_warm_difference_remain_visible(self):
        for role, index, changed in [('original', 0, False), ('stock', 0, True),
                                     ('original', -1, True), ('stock', -1, False)]:
            with self.subTest(role=role, index=index), self.assertRaises(ValueError):
                row = self.row(role)
                row['replies'][index]['ad'] = changed
                validate_replies(row, self.spec(row), role)

    def test_ad_request_control_sets_ad_and_clears_do_in_actual_independent_input(self):
        row = self.row()
        spec = self.spec(row)
        first = query_wire(spec, spec['steps'][0], 0)
        control = query_wire(spec, spec['steps'][-1], len(spec['steps']) - 1)
        self.assertEqual(struct.unpack_from('!H', first, 2)[0], 0x0100)
        self.assertEqual(struct.unpack_from('!H', control, 2)[0], 0x0120)
        opt_offset = control.index(b'\0', 12) + 1 + 4
        self.assertEqual(struct.unpack_from('!I', control, opt_offset + 5)[0], 0)
        row['replies'][-1]['query_sha256'] = row['replies'][0]['query_sha256']
        with self.assertRaises(ValueError):
            validate_replies(row, spec, 'observer')

    def test_exact_entries_and_covering_fallback_keep_distinct_sources_and_scopes(self):
        for field, value in [('scope_use', 'Covering'), ('answer_scope', 'Some(Reported(24))'),
                             ('client_source', 32)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                row = self.row()
                row['snapshots'][0]['entries'][0][field] = value
                validate_cache(row, self.spec(row), 'default')
        row = self.row()
        for entry in row['snapshots'][-1]['entries']:
            entry['selected'] = entry['scope_use'] == 'ExactSource(24)'
        with self.assertRaises(ValueError):
            validate_cache(row, self.spec(row), 'default')

    def test_selected_answer_is_independent_of_retained_entry_count(self):
        for kind, index, wrong in [('exact-plain', -1, '192.0.2.12'), ('overlap-plain', 2, '192.0.2.16')]:
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                row = self.row(kind=kind)
                row['replies'][index]['answers'][0]['address'] = wrong
                validate_replies(row, self.spec(row), 'observer')

    def test_signature_visibility_follows_do_even_when_ad_is_requested(self):
        row = self.row(kind='exact-do')
        row['replies'][-1]['answers'].append(copy.deepcopy(row['replies'][0]['answers'][1]))
        with self.assertRaises(ValueError):
            validate_replies(row, self.spec(row), 'observer')
        row = self.row(kind='exact-do')
        row['replies'][0]['answers'].pop()
        with self.assertRaises(ValueError):
            validate_replies(row, self.spec(row), 'observer')

    def test_peer_work_and_exact_to_covering_prefix_order_are_bound(self):
        row = self.row('stock')
        row['replies'][2]['peer_queries'] = 9
        with self.assertRaises(ValueError):
            validate_replies(row, self.spec(row), 'stock')
        row = self.row('stock')
        next(q for q in row['queries'] if q['type'] == 'A')['ecs']['source'] = 25
        with self.assertRaises(ValueError):
            validate_queries(row, self.spec(row), 'stock')

    def test_warm_reads_cannot_churn_reservations_or_merge_identical_network_keys(self):
        row = self.row()
        row['snapshots'][1]['entries'][0]['charge'] += 1
        row['snapshots'][1]['bytes'] += 1
        with self.assertRaises(ValueError):
            validate_cache(row, self.spec(row), 'default')
        row = self.row()
        row['snapshots'][-1]['entries'][0]['client_source'] = 24
        with self.assertRaises(ValueError):
            validate_cache(row, self.spec(row), 'default')

    def test_original_retained_proof_and_common_observations_cannot_be_substituted(self):
        row = self.row('original')
        row['retained'][-1][0]['proof'] = 'Insecure'
        with self.assertRaises(ValueError):
            validate_original_cache(row, self.spec(row))
        record = copy.deepcopy(self.legacy)
        record['results'][0]['replies'][0]['reply_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            compare_parents(record)

    def test_query_forms_routes_and_live_controls_cannot_be_dropped(self):
        for change in (lambda r: r['results'].pop(),
                       lambda r: r['source_sha256'].pop(next(iter(r['source_sha256']))),
                       lambda r: r['results'][0]['authority'].update(peer_queries=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                record = copy.deepcopy(self.records['stock'])
                change(record)
                validate(record, 'stock', 'default', require_current=False)


if __name__ == '__main__':
    unittest.main()
