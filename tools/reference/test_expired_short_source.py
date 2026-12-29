"""Controls for missing evidence, held-request ordering and retained expiry state."""

import copy
import hashlib
import json
import unittest
from unittest.mock import patch

from runtime_test_fixture import verify_routes
from expired_short_source_case import load_spec, workload
from verify_expired_short_source import (FOLDER, validate, validate_cache, validate_hold_events,
                                         validate_original_cache, validate_replies, verify)


class ExpiredSocketTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = load_spec()
        cls.stock = json.loads((FOLDER / 'stock-default.json').read_bytes())
        cls.observer = json.loads((FOLDER / 'observer-native.json').read_bytes())
        cls.original = json.loads((FOLDER / 'original-legacy.json').read_bytes())

    def recipe(self, row, legacy=False):
        return workload(self.spec, row['family'], row['kind'], legacy)

    def test_workload_is_built_once_per_profile_and_validation(self):
        profiles = {(row['family'], row['kind']) for row in self.stock['results']}
        with patch('verify_expired_short_source.workload', wraps=workload) as build:
            for attempt in (1, 2):
                validate(self.stock, 'stock', 'default', require_current=False)
                self.assertEqual(build.call_count, attempt * len(profiles))

    def test_complete_source_bound_matrix_and_refactor_controls(self):
        self.assertEqual(verify(require_current=False), 298)
        self.assertEqual(verify_routes(verify), 298)

    def test_missing_observation_is_not_a_measured_zero(self):
        changes = (
            lambda row: row['replies'][1].pop('held'),
            lambda row: row['replies'][1]['held'].update(client_before_peer_release=True),
            lambda row: row['replies'][1]['held'].update(held_ms=849),
            lambda row: row['replies'][1]['held'].update(held_ms=True),
            lambda row: row['replies'][1]['held'].update(expiry_wait_ms=1499),
            lambda row: row['replies'][1]['held'].update(peer_queries_before_release=0),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = copy.deepcopy(self.stock['results'][0])
                mutate(row)
                validate_replies(row, self.recipe(row), 'stock', False)

    def test_expired_data_cannot_replace_the_fresh_peer_answer(self):
        changes = (
            lambda row: row['replies'][1]['answers'][0].update(address='192.0.2.25'),
            lambda row: row['replies'][1]['answers'][0].update(ttl=30),
            lambda row: row['replies'][1]['ecs'].update(scope=25),
            lambda row: row['replies'][1].update(source=row['replies'][0]['source']),
            lambda row: row['replies'][1].update(peer_queries=1),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = copy.deepcopy(self.stock['results'][0])
                mutate(row)
                validate_replies(row, self.recipe(row), 'stock', False)

    def test_stale_eligible_is_distinct_from_fresh_or_selected(self):
        baseline = self.observer['results'][0]
        for field, value in (('fresh', True), ('eligible', False), ('stale_allowed', False), ('ttl', 90), ('selected', True)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                row = copy.deepcopy(baseline)
                old, = [entry for entry in row['snapshots'][1]['entries'] if entry['ttl'] == 1]
                old[field] = value
                validate_cache(row, self.recipe(row), 'native')
        row = copy.deepcopy(baseline)
        row['snapshots'][1]['route'] = 0
        with self.assertRaises(ValueError):
            validate_cache(row, self.recipe(row), 'native')

    def test_original_pre_lookup_expiry_must_be_observed(self):
        changes = (
            lambda row: row['retained'].pop(1),
            lambda row: row['retained'][1][0].update(expired=False),
            lambda row: row['retained'][1][0].update(ttl=1),
            lambda row: row['retained'][2].clear(),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = copy.deepcopy(self.original['results'][0])
                mutate(row)
                validate_original_cache(row, self.recipe(row, True))

    def test_raw_release_order_and_positive_peer_control_are_required(self):
        row = copy.deepcopy(self.stock['results'][0])
        row['replies'][1]['held']['held_query_sha256'] = hashlib.sha256(bytes.fromhex('01')).hexdigest()
        events = [dict(event='peer-exchange', query_hex='00'),
                  dict(event='held-query', query_hex='01', source='127.0.0.1'),
                  dict(event='held-observation', value=copy.deepcopy(row['replies'][1]['held'])),
                  dict(event='peer-exchange', query_hex='01'),
                  dict(event='client-exchange', phase=row['replies'][1]['phase'])]
        validate_hold_events(row, events)
        changes = (
            lambda logs: logs.insert(2, logs.pop(3)),
            lambda logs: logs.pop(0),
            lambda logs: logs.append(dict(event='unexpected-early-client')),
            lambda logs: logs[2]['value'].update(held_ms=0),
            lambda logs: logs[1].update(source='127.0.0.2'),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                logs = copy.deepcopy(events)
                mutate(logs)
                validate_hold_events(row, logs)

    def test_profiles_sources_and_live_route_identity_are_bound(self):
        changes = (
            lambda record: record['results'].pop(),
            lambda record: record['source_sha256'].pop(next(iter(record['source_sha256']))),
            lambda record: record['results'][1].update(process=record['results'][0]['process']),
            lambda record: record['results'][0]['route_controls'].pop(),
            lambda record: record['results'][0]['replies'][1]['held'].update(
                held_query_sha256=record['results'][0]['queries'][0]['query_sha256']),
            lambda record: record['results'][0]['fallback_snapshots'][1].update(route=0),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                record = copy.deepcopy(self.observer)
                mutate(record)
                validate(record, 'observer', 'native', require_current=False)


if __name__ == '__main__':
    unittest.main()
