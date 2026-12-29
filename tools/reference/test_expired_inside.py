"""Controls for covered-client stale delivery and independently completed refresh."""

import copy
import hashlib
import json
import unittest
from unittest.mock import patch

from runtime_test_fixture import verify_routes
from expired_inside_case import load_spec, workload
from verify_expired_inside import (FOLDER, validate, validate_cache, validate_hold_events,
                                   validate_original_cache, validate_replies, verify)


class ExpiredInsideTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = load_spec()
        cls.stock = json.loads((FOLDER / 'stock-default.json').read_bytes())
        cls.observer = json.loads((FOLDER / 'observer-native.json').read_bytes())
        cls.original = json.loads((FOLDER / 'original-default.json').read_bytes())

    def recipe(self, row):
        return workload(self.spec, row['family'], row['kind'])

    def test_workload_is_built_once_per_profile_and_validation(self):
        profiles = {(row['family'], row['kind']) for row in self.stock['results']}
        with patch('verify_expired_inside.workload', wraps=workload) as build:
            for attempt in (1, 2):
                validate(self.stock, 'stock', 'default', require_current=False)
                self.assertEqual(build.call_count, attempt * len(profiles))

    def test_complete_source_bound_matrix_and_parent_controls(self):
        self.assertEqual(verify(require_current=False), 298)
        self.assertEqual(verify_routes(verify), 298)

    def test_held_arrival_is_not_a_completed_exchange(self):
        for validating in (False, True):
            baseline = next(row for row in self.stock['results'] if row['validating'] is validating)
            validate_replies(baseline, self.recipe(baseline), 'stock')
            changes = (
                lambda row: row['replies'][1].update(peer_completed_exchanges=row['replies'][1]['peer_queries']),
                lambda row: row['replies'][1].update(peer_queries=row['replies'][1]['peer_completed_exchanges']),
                lambda row: row['replies'][1]['held'].update(completed_before_release=row['replies'][1]['peer_queries']),
                lambda row: row['replies'][1]['held'].update(arrivals_before_release=row['replies'][1]['peer_completed_exchanges']),
            )
            for index, mutate in enumerate(changes):
                with self.subTest(validating=validating, control=index), self.assertRaises(ValueError):
                    row = copy.deepcopy(baseline)
                    mutate(row)
                    validate_replies(row, self.recipe(row), 'stock')

    def test_early_reply_and_stale_diagnostics_require_positive_witnesses(self):
        changes = (
            lambda row: row['replies'][1].pop('held'),
            lambda row: row['replies'][1]['held'].update(client_before_peer_release=False),
            lambda row: row['replies'][1]['held'].update(client_reply_ms=None),
            lambda row: row['replies'][1]['held'].update(client_reply_ms=True),
            lambda row: row['replies'][1]['held'].update(held_ms=849),
            lambda row: row['replies'][1]['held'].update(expiry_wait_ms=1499),
            lambda row: row['replies'][1].pop('ede'),
            lambda row: row['replies'][1]['ede'][0].update(code=0),
            lambda row: row['replies'][1]['answers'][0].update(address='192.0.2.99'),
            lambda row: row['replies'][1]['answers'][0].update(ttl=1),
            lambda row: row['replies'][1]['ecs'].update(scope=0),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = copy.deepcopy(self.stock['results'][0])
                mutate(row)
                validate_replies(row, self.recipe(row), 'stock')

    def test_original_waits_for_refresh_and_does_not_inherit_native_stale_result(self):
        changes = (
            lambda row: row['replies'][1]['held'].update(client_before_peer_release=True),
            lambda row: row['replies'][1]['held'].update(client_reply_ms=0),
            lambda row: row['replies'][1]['answers'][0].update(address='192.0.2.25'),
            lambda row: row['retained'][1][0].update(expired=False),
            lambda row: row['retained'].pop(),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = copy.deepcopy(self.original['results'][0])
                mutate(row)
                validate_replies(row, self.recipe(row), 'original')
                validate_original_cache(row, self.recipe(row))

    def test_stale_selection_keeps_refresh_in_flight(self):
        changes = (
            lambda snapshot: snapshot.update(flight_count=0),
            lambda snapshot: snapshot.update(request_in_flight=False),
            lambda snapshot: snapshot['entries'][0].update(selected=False),
            lambda snapshot: snapshot['entries'][0].update(fresh=True),
            lambda snapshot: snapshot['entries'][0].update(eligible=False),
            lambda snapshot: snapshot.update(route=0),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = copy.deepcopy(self.observer['results'][0])
                mutate(row['snapshots'][1])
                validate_cache(row, self.recipe(row), 'native')

    def test_warm_read_selects_fresh_global_data_without_more_peer_work(self):
        changes = (
            lambda row: row['replies'][2].update(peer_queries=row['replies'][2]['peer_queries'] + 1),
            lambda row: row['replies'][2].update(peer_completed_exchanges=row['replies'][2]['peer_completed_exchanges'] - 1),
            lambda row: row['replies'][2]['answers'][0].update(address='192.0.2.25'),
            lambda row: row['snapshots'][3].update(flight_count=1),
            lambda row: row['snapshots'][3]['entries'][0].update(selected=not row['snapshots'][3]['entries'][0]['selected']),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = copy.deepcopy(self.observer['results'][0])
                mutate(row)
                validate_replies(row, self.recipe(row), 'observer')
                validate_cache(row, self.recipe(row), 'native')

    def test_raw_early_delivery_release_and_warm_completion_order(self):
        for role, record in (('stock', self.stock), ('original', self.original)):
            row = copy.deepcopy(record['results'][0])
            row['replies'][1]['held']['held_query_sha256'] = hashlib.sha256(bytes.fromhex('01')).hexdigest()
            prime = dict(event='client-exchange', phase=row['replies'][0]['phase'])
            delivered = dict(event='client-exchange', phase=row['replies'][1]['phase'])
            observed = dict(event='inside-held-observation', value=copy.deepcopy(row['replies'][1]['held']))
            answered = dict(event='peer-exchange', query_hex='01')
            events = [dict(event='peer-exchange', query_hex='00'), prime,
                      dict(event='held-query', query_hex='01', source='127.0.0.1')]
            events += [delivered, observed, answered] if role == 'stock' else [observed, answered, delivered]
            events.append(dict(event='client-exchange', phase=row['replies'][2]['phase']))
            validate_hold_events(row, events, role)
            changes = (
                lambda logs: logs.insert(3, logs.pop(5)),
                lambda logs: logs.pop(0),
                lambda logs: logs.append(dict(event='unexpected-duplicate-client')),
                lambda logs: logs[2].update(source='127.0.0.2'),
                lambda logs: logs.pop(),
            )
            for index, mutate in enumerate(changes):
                with self.subTest(role=role, control=index), self.assertRaises(ValueError):
                    logs = copy.deepcopy(events)
                    mutate(logs)
                    validate_hold_events(row, logs, role)

    def test_profiles_sources_builds_and_competing_routes_are_bound(self):
        changes = (
            lambda record: record['results'].pop(),
            lambda record: record['source_sha256'].pop(next(iter(record['source_sha256']))),
            lambda record: record['results'][1].update(process=record['results'][0]['process']),
            lambda record: record['build'].update(rustc='unverified'),
            lambda record: record['results'][0]['route_controls'].pop(),
            lambda record: record['results'][0]['fallback_snapshots'][1].update(route=0),
            lambda record: record['results'][0]['replies'][1]['held'].update(
                held_query_sha256=record['results'][0]['queries'][0]['query_sha256']),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                record = copy.deepcopy(self.observer)
                mutate(record)
                validate(record, 'observer', 'native', require_current=False)


if __name__ == '__main__':
    unittest.main()
