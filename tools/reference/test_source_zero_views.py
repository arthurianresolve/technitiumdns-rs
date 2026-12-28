"""Reject conflated zero keys, lost view state, stale reuse and fabricated expiry."""

import copy
import json
import unittest
from unittest.mock import patch

from runtime_test_fixture import verify_routes
import verify_source_zero_views as evidence


class SourceZeroViewControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = {(role, p): json.loads((evidence.FOLDER / f'{role}-{p}.json').read_bytes())
                       for role in ('original', 'stock', 'observer') for p in evidence.case.load_spec()['positions']}
        cls.controls = {label: json.loads((evidence.FOLDER / f'control-{label}.json').read_bytes()) for label in ('view', 'core')}
        cls.witness = json.loads((evidence.FOLDER / 'lifecycle-witness.json').read_bytes())

    def row(self, role='observer', position='default', expired='zero', family=4, validating=True):
        return copy.deepcopy(next(r for r in self.records[role, position]['results'] if r['transport'] == 'udp' and
                                  r['family'] == family and r['validating'] is validating and
                                  r['kind'] == f'u4-{expired}-v0' and r['repeat'] == 'a'))

    def spec(self, row):
        return evidence.case.workload(evidence.case.load_spec(), row['family'], row['kind'])

    def test_query_inputs_are_shared_only_within_one_validation(self):
        record = self.records['stock', 'default']
        frozen = evidence.case.load_spec()
        with patch.object(evidence.case, 'query_wire', wraps=evidence.case.query_wire) as wire:
            evidence.validate(record, 'stock', 'default', require_current=False)
            self.assertEqual(wire.call_count, len(frozen['families']) * len(frozen['kinds']) * 16)
        with patch.object(evidence.case, 'query_wire', return_value=b'wrong'):
            with self.assertRaisesRegex(ValueError, 'inputs or work'):
                evidence.validate(record, 'stock', 'default', require_current=False)

    def test_complete_source_bound_matrix_and_both_independent_original_primitives(self):
        self.assertEqual(evidence.verify(require_current=False), 2344)
        self.assertEqual(verify_routes(evidence.verify), 2344)
        result = evidence.parent_comparison(self.controls)['comparisons']
        self.assertEqual((result['view']['replies'], result['core']['replies']), (40, 128))

    def test_identical_networks_keep_distinct_source_keys_and_class_reports(self):
        for field, value in (('scope_use', 'Covering'), ('client_source', 24), ('answer_scope', 'Some(Reported(0))')):
            row = self.row()
            entry = next(e for e in row['snapshots'][3]['entries'] if e['scope_use'] == 'ExactSource(0)')
            entry[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.validate_cache(row, self.spec(row), 'default')

    def test_zero_client_prefers_covering_until_covering_expires(self):
        row = self.row(expired='cover')
        row['replies'][4]['answers'][0]['address'] = '192.0.2.10'
        with self.assertRaises(ValueError):
            evidence.validate_replies(row, self.spec(row), 'observer')
        row = self.row(expired='cover')
        row['replies'][8]['answers'][0]['address'] = '192.0.2.20'
        with self.assertRaises(ValueError):
            evidence.validate_replies(row, self.spec(row), 'observer')

    def test_actual_selection_must_name_the_surviving_class_in_its_own_view(self):
        row = self.row(expired='cover')
        snapshot = row['snapshots'][8]
        for entry in snapshot['entries']:
            entry['selected'] = entry['route'] != snapshot['route'] and entry['scope_use'] == 'ExactSource(0)'
        with self.assertRaises(ValueError):
            evidence.validate_cache(row, self.spec(row), 'default')

    def test_expiry_releases_exactly_one_index_and_byte_charge(self):
        row = self.row()
        for field in ('entry_count', 'scope_count', 'bytes'):
            changed = copy.deepcopy(row); changed['snapshots'][8][field] += 1
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.validate_cache(changed, self.spec(changed), 'default')

    def test_post_expiry_refresh_does_not_replace_the_sibling_view(self):
        row = self.row(expired='cover')
        row['snapshots'][-1]['entries'][0]['route'] += 10
        with self.assertRaises(ValueError):
            evidence.validate_cache(row, self.spec(row), 'default')
        row = self.row(expired='cover')
        row['replies'][-1]['answers'][0]['address'] = '192.0.2.80'
        with self.assertRaises(ValueError):
            evidence.validate_replies(row, self.spec(row), 'observer')

    def test_original_private_cache_does_not_gain_native_public_classes(self):
        row = self.row('original')
        next(r for r in row['retained'][-1] if r['type'] == 'A')['scope'] = '0.0.0.0/0'
        with self.assertRaises(ValueError):
            evidence.validate_original(row, self.spec(row))

    def test_address_free_disclosure_and_validation_work_remain_distinct(self):
        for role, alter in (
            ('observer', lambda r: next(q for q in r['queries'] if q['ecs'] is not None)['ecs'].update(source=24)),
            ('original', lambda r: next(q for q in r['queries'] if q['type'] == 'A').update(ecs=dict(address='0.0.0.0', source=0, scope=0))),
            ('observer', lambda r: r['queries'].pop()),
        ):
            row = self.row(role); alter(row)
            with self.subTest(role=role), self.assertRaises(ValueError):
                evidence.validate_queries(row, self.spec(row), role)

    def test_original_common_client_inputs_cannot_be_substituted(self):
        current = copy.deepcopy(self.controls['core'])
        current['results'][0]['replies'][0]['query_sha256'] = '0' * 64
        frozen = json.loads((evidence.ROOT / evidence.case.load_spec()['parents']['core_reference']['path']).read_bytes())
        with self.assertRaises(ValueError):
            evidence.compare_common(current, frozen)

    def test_no_profile_or_source_binding_can_be_dropped(self):
        for change in (lambda r: r['results'].pop(),
                       lambda r: r['source_sha256'].pop(next(iter(r['source_sha256']))),
                       lambda r: r['capture_execution'].update(configured_workers=0)):
            record = copy.deepcopy(self.records['stock', 'default']); change(record)
            with self.assertRaises(ValueError):
                evidence.validate(record, 'stock', 'default', require_current=False)

    def test_elapsed_expiry_and_physical_policy_witness_cannot_be_fabricated(self):
        for alter in (
            lambda w: w['expiry'].update(since_prime_ms=1999),
            lambda w: w.update(stale_policy='enabled'),
            lambda w: w['listeners'][0].update(socket_family=10),
            lambda w: w.update(raw_capture_sha256='0' * 64),
        ):
            record = copy.deepcopy(self.witness); alter(record['observations'][0]['witness'])
            with self.assertRaises(ValueError):
                evidence.validate_witness(record, self.records)


if __name__ == '__main__':
    unittest.main()
