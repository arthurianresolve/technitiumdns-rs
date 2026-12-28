"""Controls for signed denial semantics, retained state and independent comparison."""

import copy
import json
import unittest

from runtime_test_fixture import verify_routes
from signed_zero_denial_case import load_spec
from verify_signed_zero_denial import (
    FOLDER, comparison, validate, validate_cache, validate_original_cache, validate_replies, verify,
)


class SignedZeroDenialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = {role: json.loads((FOLDER / (role + '.json')).read_bytes())
                       for role in ('original', 'stock', 'observer')}
        cls.spec = load_spec()

    def test_all_profiles_and_independent_processes(self):
        self.assertEqual(verify(require_current=False), 48)
        self.assertEqual(verify_routes(verify), 48)

    def test_client_and_peer_controls(self):
        baseline = next(row for row in self.records['stock']['results'] if row['validating'])
        changes = (
            lambda row: row['replies'][3]['authority'][0].update(ttl=1),
            lambda row: row['replies'][3]['authority'].pop(),
            lambda row: row['replies'][3]['authority'][1].update(independently_verified=False),
            lambda row: row['replies'][3].update(rcode=2),
            lambda row: row['replies'][1]['ecs'].update(source=24),
            lambda row: row['replies'][5]['answers'][0].update(address='192.0.2.114'),
            lambda row: row['replies'][5].update(peer_queries=28),
            lambda row: row['queries'].pop(),
            lambda row: row['queries'][0].update(ecs=dict(address='198.51.100.0', source=24, scope=0)),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index):
                row = copy.deepcopy(baseline)
                mutate(row)
                with self.assertRaises(ValueError):
                    validate_replies(row, self.spec, 'stock')

    def test_native_cache_controls(self):
        baseline = self.records['observer']['results'][0]
        changes = (
            lambda row: row['snapshots'].pop(),
            lambda row: row['snapshots'][3].update(failure_count=1),
            lambda row: row['snapshots'][3].update(bytes=1),
            lambda row: row['snapshots'][3].update(flight_count=1),
            lambda row: row['snapshots'][3]['entries'][-1].update(network='198.51.0.0/16'),
            lambda row: row['snapshots'][3]['entries'][-1].update(ttl=0),
            lambda row: row['snapshots'][5]['entries'][-1].update(selected=False),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index):
                row = copy.deepcopy(baseline)
                mutate(row)
                with self.assertRaises(ValueError):
                    validate_cache(row, self.spec)

    def test_original_expired_state_controls(self):
        baseline = self.records['original']['results'][0]
        for field, value in (('expired', False), ('stale', False), ('ttl', 0), ('original_ttl', 30),
                             ('soa_ttl', 0), ('soa_minimum', 30), ('special', None)):
            with self.subTest(field=field):
                row = copy.deepcopy(baseline)
                negative = next(record for record in row['retained'][3] if record['special'] is not None)
                negative[field] = value
                with self.assertRaises(ValueError):
                    validate_original_cache(row, self.spec)

    def test_measurements_require_numeric_zero(self):
        original = copy.deepcopy(self.records['original']['results'][0])
        negative = next(record for record in original['retained'][3] if record['special'] is not None)
        negative['soa_minimum'] = False
        with self.subTest(field='SOA minimum'), self.assertRaises(ValueError):
            validate_original_cache(original, self.spec)
        native = copy.deepcopy(self.records['observer']['results'][0])
        native['snapshots'][3]['failure_count'] = False
        with self.subTest(field='failure count'), self.assertRaises(ValueError):
            validate_cache(native, self.spec)

    def test_source_build_isolation_and_repeat_controls(self):
        changes = (
            lambda record: record['results'].pop(),
            lambda record: record['results'][1].update(process=record['results'][0]['process']),
            lambda record: record['results'][0].update(namespace=record['results'][0]['outer_namespace']),
            lambda record: record['results'][0]['authority'].update(peer_queries=1),
            lambda record: record['build'].update(binary_sha256='0' * 64),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index):
                record = copy.deepcopy(self.records['stock'])
                mutate(record)
                with self.assertRaises(ValueError):
                    validate(record, 'stock', require_current=False)

    def test_comparison_does_not_hide_unexpected_or_missing_differences(self):
        changes = (
            lambda record: record['results'][0]['replies'][1].update(do=True),
            lambda record: record['results'][0]['replies'][1].update(ad=True),
            lambda record: record['results'][0]['replies'][5]['answers'][0].update(ttl=55),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index):
                original = copy.deepcopy(self.records['original'])
                mutate(original)
                with self.assertRaises(ValueError):
                    comparison(original, self.records['stock'])


if __name__ == '__main__':
    unittest.main()
