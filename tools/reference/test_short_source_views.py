"""Controls for public-prefix overlap across private cache and refresh namespaces."""

import copy
import hashlib
import json
import unittest
from unittest.mock import patch

from runtime_test_fixture import verify_routes
from short_source_views_case import load_spec, workload
from verify_short_source_views import (FOLDER, validate, validate_cache, validate_events,
                                       validate_original_cache, validate_queries, validate_replies, verify)


class ShortSourceViewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = load_spec()
        cls.stock = json.loads((FOLDER / 'stock-default.json').read_bytes())
        cls.observer = json.loads((FOLDER / 'observer-native.json').read_bytes())
        cls.original = json.loads((FOLDER / 'original-default.json').read_bytes())

    def recipe(self, row):
        return workload(self.spec, row['family'], row['kind'])

    def row(self, record, kind='expired', validating=False):
        return copy.deepcopy(next(row for row in record['results'] if row['kind'] == kind and row['validating'] is validating))

    def test_recipes_are_local_to_each_report_and_controls_are_preserved(self):
        record = copy.deepcopy(self.observer)
        profiles = {(row['family'], row['kind']) for row in record['results']}
        with patch('verify_short_source_views.workload', wraps=workload) as build:
            for _ in range(2):
                validate(record, 'observer', 'native', require_current=False)
                self.assertEqual(build.call_count, len(profiles))
                self.assertEqual(record, self.observer)
                build.reset_mock()

    def test_complete_source_bound_matrix_and_plain_core_controls(self):
        self.assertEqual(verify(require_current=False), 584)
        self.assertEqual(verify_routes(verify), 584)

    def test_right_global_answer_cannot_replace_the_left_narrow_answer(self):
        for kind in ('live', 'expired'):
            for phase in (2, 4):
                with self.subTest(kind=kind, phase=phase), self.assertRaises(ValueError):
                    row = self.row(self.stock, kind)
                    row['replies'][phase]['answers'][0]['address'] = '192.0.2.24'
                    validate_replies(row, self.recipe(row), 'stock')
            row = self.row(self.stock, kind)
            row['replies'][3]['answers'][0]['address'] = '192.0.2.99'
            with self.assertRaises(ValueError):
                validate_replies(row, self.recipe(row), 'stock')

    def test_held_stale_delivery_requires_arrival_and_completion_witnesses(self):
        changes = (
            lambda row: row['replies'][2].pop('held'),
            lambda row: row['replies'][2].pop('ede'),
            lambda row: row['replies'][2].update(peer_completed_exchanges=row['replies'][2]['peer_queries']),
            lambda row: row['replies'][2]['held'].update(client_before_peer_release=False),
            lambda row: row['replies'][2]['held'].update(client_reply_ms=True),
            lambda row: row['replies'][2]['held'].update(held_ms=849),
            lambda row: row['replies'][2]['held'].update(expiry_wait_ms=1499),
            lambda row: row['replies'][3].update(peer_queries=row['replies'][3]['peer_queries'] + 1),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = self.row(self.stock)
                mutate(row)
                validate_replies(row, self.recipe(row), 'stock')

    def test_refresh_and_public_scope_indexes_stay_in_their_view(self):
        changes = (
            lambda row: row['snapshots'][2].update(flight_count=0),
            lambda row: row['snapshots'][2].update(request_in_flight=False),
            lambda row: row['snapshots'][3]['entries'].pop(),
            lambda row: row['snapshots'][4].update(route=row['snapshots'][0]['route']),
            lambda row: row['snapshots'][5].update(route=row['snapshots'][1]['route']),
            lambda row: row['snapshots'][0]['entries'][0].update(client_source=24),
            lambda row: row['snapshots'][0].update(bytes=0),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = self.row(self.observer)
                mutate(row)
                validate_cache(row, self.recipe(row), 'native')

    def test_original_private_state_and_public_peer_disclosure_are_distinct(self):
        row = self.row(self.original)
        row['retained'][1][1]['scope'] = row['retained'][1][0]['scope']
        with self.assertRaises(ValueError):
            validate_original_cache(row, self.recipe(row))
        row = self.row(self.original)
        row['queries'][0]['ecs'] = dict(address='198.51.100.8', source=32, scope=0)
        with self.assertRaises(ValueError):
            validate_queries(row, self.recipe(row), 'original')
        row = self.row(self.original)
        row['retained'][2][0]['expired'] = False
        with self.assertRaises(ValueError):
            validate_original_cache(row, self.recipe(row))

    def test_cold_validated_scope_variation_is_preserved_within_measured_bounds(self):
        row = self.row(self.original, 'live', True)
        for scope in (0, 32):
            row['replies'][0]['ecs']['scope'] = scope
            validate_replies(row, self.recipe(row), 'original')
        row['replies'][0]['ecs']['scope'] = 25
        with self.assertRaises(ValueError):
            validate_replies(row, self.recipe(row), 'original')

    def test_repeated_wire_queries_are_distinguished_by_their_event_order(self):
        row = self.row(self.stock)
        row['replies'][2]['held']['held_query_sha256'] = hashlib.sha256(bytes.fromhex('01')).hexdigest()
        phases = [reply['phase'] for reply in row['replies']]
        events = [dict(event='peer-exchange', query_hex='00'), dict(event='client-exchange', phase=phases[0]),
                  dict(event='peer-exchange', query_hex='01'), dict(event='client-exchange', phase=phases[1]),
                  dict(event='held-query', query_hex='01', source='127.0.0.1'),
                  dict(event='client-exchange', phase=phases[2]),
                  dict(event='view-held-observation', value=copy.deepcopy(row['replies'][2]['held'])),
                  dict(event='peer-exchange', query_hex='01'), dict(event='client-exchange', phase=phases[3]),
                  dict(event='client-exchange', phase=phases[4])]
        validate_events(row, events)
        changes = (
            lambda logs: logs.insert(5, logs.pop(7)),
            lambda logs: logs.pop(0),
            lambda logs: logs.append(dict(event='peer-exchange', query_hex='01')),
            lambda logs: logs[4].update(source='127.0.0.2'),
            lambda logs: logs.pop(),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                logs = copy.deepcopy(events)
                mutate(logs)
                validate_events(row, logs)

    def test_source_build_app_identity_and_competing_route_controls_are_required(self):
        changes = (
            lambda record: record['results'].pop(),
            lambda record: record['source_sha256'].pop(next(iter(record['source_sha256']))),
            lambda record: record['build'].update(rustc='unverified'),
            lambda record: record['results'][0]['route_controls'].pop(),
            lambda record: record['results'][0]['fallback_snapshots'][1].update(route=0),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                record = copy.deepcopy(self.observer)
                mutate(record)
                validate(record, 'observer', 'native', require_current=False)
        record = copy.deepcopy(self.original)
        record['results'][0]['loaded_assemblies'].pop('AdvancedForwardingApp')
        with self.assertRaises(ValueError):
            validate(record, 'original', 'default', require_current=False)


if __name__ == '__main__':
    unittest.main()
