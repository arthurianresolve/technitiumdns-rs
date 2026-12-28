"""Reject substituted views, public scopes, physical sockets and request forms."""

import copy
import json
import unittest

from runtime_test_fixture import verify_routes
from overlap_views_case import load_spec, workload
from verify_overlap_views import (
    FOLDER, compare_parents, validate, validate_main_cache, validate_main_controls,
    validate_main_original, validate_main_queries, validate_main_replies, validate_sockets, verify,
)


class OverlapViewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = {
            (role, position): json.loads((FOLDER / f'{role}-{position}.json').read_bytes())
            for role in ('original', 'stock', 'observer') for position in load_spec()['positions']
        }
        cls.legacy = json.loads((FOLDER / 'original-legacy.json').read_bytes())
        cls.sockets = json.loads((FOLDER / 'upstream-sockets.json').read_bytes())

    def row(self, role='observer', position='default', kind='u6-plain-v1', validating=True):
        return copy.deepcopy(next(r for r in self.records[role, position]['results']
                                  if r['transport'] == 'udp' and r['family'] == 4 and
                                  r['kind'] == kind and r['validating'] is validating and r['repeat'] == 'a'))

    def spec(self, row):
        return workload(load_spec(), row['family'], row['kind'])

    def test_complete_matrix_and_independent_common_original(self):
        self.assertEqual(verify(require_current=False), 2320)
        self.assertEqual(verify_routes(verify), 2320)
        self.assertEqual(compare_parents(self.legacy)['compared_client_replies'], 40)

    def test_original_first_scope_bounds_include_measured_nonvalidating_marker(self):
        row = self.row('original', kind='u4-do-v0', validating=False)
        spec = self.spec(row)
        for scope in (0, 32):
            row['replies'][0]['ecs']['scope'] = scope
            validate_main_replies(row, spec, 'original')
        row['replies'][0]['ecs']['scope'] = 24
        with self.assertRaises(ValueError):
            validate_main_replies(row, spec, 'original')
        row = self.row('original', validating=False)
        row['replies'][-1]['ecs']['scope'] = 0
        with self.assertRaises(ValueError):
            validate_main_replies(row, self.spec(row), 'original')

    def test_native_scope_comes_from_peer_and_selected_object_not_private_marker(self):
        for scope in (0, 32):
            row = self.row()
            row['replies'][0]['ecs']['scope'] = scope
            with self.assertRaises(ValueError):
                validate_main_replies(row, self.spec(row), 'observer')

    def test_second_view_cannot_reuse_first_view_answer(self):
        row = self.row()
        row['replies'][2]['answers'][0]['address'] = row['replies'][0]['answers'][0]['address']
        with self.assertRaises(ValueError):
            validate_main_replies(row, self.spec(row), 'observer')
        row = self.row()
        row['snapshots'][-1]['entries'][0]['route'] += 2
        with self.assertRaises(ValueError):
            validate_main_cache(row, self.spec(row), 'default')

    def test_warm_selection_and_byte_reservations_cannot_be_substituted(self):
        row = self.row()
        for entry in row['snapshots'][-1]['entries']:
            entry['selected'] = not entry['selected']
        with self.assertRaises(ValueError):
            validate_main_cache(row, self.spec(row), 'default')
        row = self.row()
        row['snapshots'][-1]['bytes'] += 1
        row['snapshots'][-1]['entries'][0]['charge'] += 1
        with self.assertRaises(ValueError):
            validate_main_cache(row, self.spec(row), 'default')

    def test_original_group_cache_retains_host_keys_and_checked_proof(self):
        row = self.row('original')
        next(r for r in row['retained'][-1] if r['type'] == 'A')['scope'] = '127.0.0.0/24'
        with self.assertRaises(ValueError):
            validate_main_original(row, self.spec(row))

    def test_original_omission_and_native_public_disclosure_remain_distinct(self):
        row = self.row('original')
        next(q for q in row['queries'] if q['type'] == 'A')['ecs'] = dict(address='198.51.100.0', source=24, scope=0)
        with self.assertRaises(ValueError):
            validate_main_queries(row, self.spec(row), 'original')
        row = self.row()
        next(q for q in row['queries'] if q['type'] == 'A')['ecs'] = None
        with self.assertRaises(ValueError):
            validate_main_queries(row, self.spec(row), 'observer')

    def test_do_ad_forms_and_per_reply_peer_work_are_bound(self):
        for field, value in (('ad', False), ('do', True), ('peer_queries', 8)):
            row = self.row()
            row['replies'][-1][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_main_replies(row, self.spec(row), 'observer')

    def test_each_view_needs_its_bound_competing_route_controls(self):
        row = self.row(position='native')
        row['route_controls'][-1]['client_source'] = row['route_controls'][0]['client_source']
        with self.assertRaises(ValueError):
            validate_main_controls(row, self.spec(row), 'observer', 'native')
        row = self.row()
        row['authority']['peer_queries'] = 1
        with self.assertRaises(ValueError):
            validate_main_controls(row, self.spec(row), 'observer', 'default')

    def test_socket_witness_cannot_change_family_source_or_process(self):
        captures = {('original', 'legacy'): self.legacy} | self.records
        for mutate in (
            lambda w: w['listeners'][0].update(socket_family=2),
            lambda w: w.update(selected_sources=['127.0.0.1']),
            lambda w: w.update(process=w['process'] + 1),
        ):
            record = copy.deepcopy(self.sockets)
            witness = next(item['witness'] for item in record['observations']
                           if item['witness']['selected_sources'] == ['::1'])
            mutate(witness)
            with self.assertRaises(ValueError):
                validate_sockets(record, captures)

    def test_no_route_family_query_form_or_source_identity_can_be_dropped(self):
        for mutate in (
            lambda r: r['results'].pop(),
            lambda r: r['source_sha256'].pop(next(iter(r['source_sha256']))),
        ):
            record = copy.deepcopy(self.records['stock', 'default'])
            mutate(record)
            with self.assertRaises(ValueError):
                validate(record, 'stock', 'default', require_current=False)


if __name__ == '__main__':
    unittest.main()
