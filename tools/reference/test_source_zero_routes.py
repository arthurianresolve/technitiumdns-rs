"""Controls for source-zero disclosure, exact-source coexistence and warm selection."""

import copy
import json
import unittest

from runtime_test_fixture import verify_routes
from source_zero_routes_case import load_spec, workload
from verify_source_zero_routes import (FOLDER, compare_parent, validate, validate_cache, validate_original_cache,
                                        validate_queries, validate_replies, verify)


class SourceZeroRoutesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = {role: json.loads((FOLDER / f'{role}-default.json').read_bytes())
                       for role in ('original', 'stock', 'observer')}
        cls.legacy = json.loads((FOLDER / 'original-legacy.json').read_bytes())

    def row(self, role='observer', validating=True):
        return copy.deepcopy(next(row for row in self.records[role]['results']
                                  if row['transport'] == 'udp' and row['family'] == 4 and
                                  row['validating'] is validating and row['repeat'] == 'a'))

    def spec(self, row):
        return workload(load_spec(), row['family'], row['kind'])

    def test_complete_source_bound_route_matrix_and_parent_controls(self):
        self.assertEqual(verify(require_current=False), 290)
        self.assertEqual(verify_routes(verify), 290)
        self.assertEqual(compare_parent(self.legacy)['compared_replies'], 8)

    def test_parent_cache_enumeration_is_unordered_but_multiplicity_is_preserved(self):
        record = copy.deepcopy(self.legacy)
        for row in record['results']:
            for cache in row['retained']:
                cache.reverse()
        self.assertEqual(compare_parent(record)['compared_replies'], 8)
        for mutation in (lambda r: r['results'][0]['retained'][1].pop(),
                         lambda r: r['results'][0]['retained'][1].append(copy.deepcopy(r['results'][0]['retained'][1][0])),
                         lambda r: r['results'][0]['loaded_assemblies'].pop('BouncyCastle.Cryptography')):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                changed = copy.deepcopy(record)
                mutation(changed)
                compare_parent(changed)

    def test_source_zero_cannot_disclose_address_bits_or_omit_native_option(self):
        cases = (
            ('original', lambda r: r['queries'][0].update(ecs=dict(address='0.0.0.0', source=0, scope=0))),
            ('stock', lambda r: r['queries'][0].update(ecs=None)),
            ('stock', lambda r: r['queries'][0]['options'][-1].update(data='00010000c63364')),
        )
        for role, change in cases:
            with self.subTest(role=role), self.assertRaises(ValueError):
                row = self.row(role)
                change(row)
                validate_queries(row, self.spec(row), role)

    def test_original_and_native_zero_warm_results_are_not_collapsed(self):
        for role in ('original', 'stock'):
            for field, value in (('ecs', None if role == 'stock' else dict(address='0.0.0.0', source=0, scope=0)),
                                 ('peer_queries', 17), ('ad', False), ('ad', 1)):
                with self.subTest(role=role, field=field), self.assertRaises(ValueError):
                    row = self.row(role)
                    row['replies'][2][field] = value
                    validate_replies(row, self.spec(row), role)

    def test_identical_networks_do_not_substitute_exact_source_for_covering_selection(self):
        changes = (
            lambda r: next(e for e in r['snapshots'][2]['entries'] if e['scope_use'] == 'Covering').update(selected=False),
            lambda r: next(e for e in r['snapshots'][2]['entries'] if e['scope_use'] == 'ExactSource(0)').update(selected=True),
            lambda r: r['snapshots'][1]['entries'].pop(),
            lambda r: next(e for e in r['snapshots'][1]['entries'] if e['scope_use'] == 'ExactSource(0)').update(scope_use='Covering'),
            lambda r: r['snapshots'][3].update(bytes=r['snapshots'][0]['bytes']),
            lambda r: r['snapshots'][3].update(flight_count=1),
        )
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                row = self.row()
                change(row)
                validate_cache(row, self.spec(row), 'default')

    def test_original_unscoped_and_covering_entries_keep_independent_identity(self):
        for change in (lambda r: r['retained'][1].pop(),
                       lambda r: next(e for e in r['retained'][2] if e['type'] == 'A' and e['scope'] is not None).update(scope=None),
                       lambda r: r['retained'][3][0].update(proof='Insecure')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                row = self.row('original')
                change(row)
                validate_original_cache(row)

    def test_tls_protocol_and_connection_work_cannot_be_substituted(self):
        from verify_checked_ecs_routes import connections
        for change in (lambda r: r['connections'][0].update(alpn='h2'),
                       lambda r: r['connections'][0].update(requests=0)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                row = copy.deepcopy(next(r for r in self.records['stock']['results'] if r['transport'] == 'dot'))
                change(row)
                connections(row['connections'], row['encrypted_exchanges'], row['queries'], row['transport'])

    def test_route_controls_connections_and_actual_build_are_bound(self):
        for change in (lambda r: r['results'].pop(),
                       lambda r: r['results'][0].update(namespace=r['results'][0]['outer_namespace']),
                       lambda r: r['source_sha256'].pop(next(iter(r['source_sha256']))),
                       lambda r: r['results'][0]['authority'].update(peer_queries=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                record = copy.deepcopy(self.records['stock'])
                change(record)
                validate(record, 'stock', 'default', require_current=False)


if __name__ == '__main__':
    unittest.main()
