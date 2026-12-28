"""Controls for absent ECS provenance, source-key identity and private view isolation."""

import copy
import json
import unittest

from runtime_test_fixture import verify_routes
from absent_peer_ecs_views_case import load_spec, workload
from verify_absent_peer_ecs_views import FOLDER, compare_parent, validate, verify
from verify_short_source_views import validate_cache, validate_replies


class AbsentPeerEcsViewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = load_spec()
        cls.stock = json.loads((FOLDER / 'stock-default.json').read_bytes())
        cls.observer = json.loads((FOLDER / 'observer-native.json').read_bytes())
        cls.originals = {position: json.loads((FOLDER / f'original-{position}.json').read_bytes())
                         for position in cls.spec['positions']}

    def row(self, record, kind='expired', validating=False):
        return copy.deepcopy(next(row for row in record['results'] if row['kind'] == kind and row['validating'] is validating))

    def recipe(self, row):
        return workload(self.spec, row['family'], row['kind'])

    def test_complete_source_bound_matrix_and_common_original_inputs(self):
        self.assertEqual(verify(require_current=False), 576)
        self.assertEqual(verify_routes(verify), 576)
        self.assertEqual(compare_parent(self.originals)['compared_replies'], 960)

    def test_reported_zero_cannot_be_substituted_for_absent_provenance(self):
        row = self.row(self.observer)
        row['snapshots'][0]['entries'][0]['answer_scope'] = 'Some(Reported(0))'
        with self.assertRaises(ValueError):
            validate_cache(row, self.recipe(row), 'native')

    def test_same_network_and_route_do_not_collapse_distinct_source_keys(self):
        row = self.row(self.observer)
        snapshot = row['snapshots'][3]
        left = row['snapshots'][0]['route']
        entries = [entry for entry in snapshot['entries'] if entry['route'] == left]
        self.assertEqual(len(entries), 2)
        self.assertEqual(len({entry['network'] for entry in entries}), 1)
        self.assertEqual(len({entry['client_source'] for entry in entries}), 2)
        old = next(entry for entry in snapshot['entries'] if entry['route'] == left and entry['ttl'] == 1)
        snapshot['entries'].remove(old)
        snapshot.update(entry_count=2, scope_count=2, bytes=sum(entry['charge'] for entry in snapshot['entries']))
        with self.assertRaises(ValueError):
            validate_cache(row, self.recipe(row), 'native')

    def test_warm_read_selects_fresh_data_among_same_scope_source_keys(self):
        row = self.row(self.observer)
        snapshot = row['snapshots'][-1]
        left = row['snapshots'][0]['route']
        for entry in snapshot['entries']:
            entry['selected'] = entry['route'] == left and entry['ttl'] == 1
        with self.assertRaises(ValueError):
            validate_cache(row, self.recipe(row), 'native')

    def test_private_markers_and_another_views_answer_never_enter_native_replies(self):
        for kind in ('live', 'expired'):
            for phase in range(5):
                with self.subTest(kind=kind, phase=phase), self.assertRaises(ValueError):
                    row = self.row(self.stock, kind)
                    row['replies'][phase]['ecs']['scope'] = 32
                    validate_replies(row, self.recipe(row), 'stock')
            row = self.row(self.stock, kind)
            row['replies'][3]['answers'][0]['address'] = '192.0.2.99'
            with self.assertRaises(ValueError):
                validate_replies(row, self.recipe(row), 'stock')

    def test_original_common_controls_reject_input_work_and_unbounded_scope_changes(self):
        changes = (
            lambda record: record['results'][0]['replies'][0].update(query_sha256='0' * 64),
            lambda record: record['results'][0]['replies'][2].update(peer_queries=0),
            lambda record: record['results'][0]['replies'][1]['ecs'].update(scope=32),
            lambda record: record['results'][0]['replies'][0]['answers'][0].update(ttl=1),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                originals = copy.deepcopy(self.originals)
                mutate(originals['default'])
                compare_parent(originals)

    def test_stale_delivery_keeps_the_refresh_flight_and_completion_distinct(self):
        row = self.row(self.observer)
        row['snapshots'][2]['flight_count'] = 0
        with self.assertRaises(ValueError):
            validate_cache(row, self.recipe(row), 'native')
        row = self.row(self.stock)
        row['replies'][2]['peer_completed_exchanges'] = row['replies'][2]['peer_queries']
        with self.assertRaises(ValueError):
            validate_replies(row, self.recipe(row), 'stock')

    def test_source_profile_build_app_and_live_route_identity_are_bound(self):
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
        record = copy.deepcopy(self.originals['default'])
        record['results'][0]['loaded_assemblies'].pop('AdvancedForwardingApp')
        with self.assertRaises(ValueError):
            validate(record, 'original', 'default', require_current=False)


if __name__ == '__main__':
    unittest.main()
