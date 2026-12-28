"""Controls for socket-source provenance, cache selection and parent stability."""

import copy
import json
import unittest

from runtime_test_fixture import verify_routes
from short_source_ecs_case import ROOT, load_spec, runner_source, workload
from verify_short_source_ecs import FOLDER, validate, validate_cache, validate_replies, verify


class ShortSourceEcsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = load_spec()
        cls.stock = json.loads((FOLDER / 'stock-default.json').read_bytes())
        cls.observer = json.loads((FOLDER / 'observer-native.json').read_bytes())
        cls.original = json.loads((FOLDER / 'original-legacy.json').read_bytes())

    def test_complete_source_bound_matrix(self):
        self.assertEqual(verify(require_current=False), 584)
        self.assertEqual(verify_routes(verify), 584)

    def test_original_listener_and_client_use_the_same_family(self):
        source = (ROOT / 'tools/reference/ResolverValidation/Program.cs').read_text()
        for position in [*self.spec['positions'], 'legacy']:
            observed = runner_source(source, position)
            self.assertIn('spec.GetProperty("ecs_family").GetInt32() == 6 ? IPAddress.IPv6Loopback : IPAddress.Loopback', observed)
            self.assertIn('new UdpClient(new IPEndPoint(endpoint.Address, 0))', observed)
            self.assertEqual('server.Forwarders =' in observed, position == 'default')

    def test_socket_address_and_returned_scope_cannot_be_substituted(self):
        changes = (
            lambda row: row['replies'][1].update(source='198.51.100.8'),
            lambda row: row['replies'][2]['answers'][0].update(address='192.0.2.24'),
            lambda row: row['replies'][2]['ecs'].update(scope=24),
            lambda row: row['replies'][0].update(query_sha256='0' * 64),
            lambda row: row['replies'][2].update(peer_queries=3),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = copy.deepcopy(self.stock['results'][0])
                mutate(row)
                validate_replies(row, workload(self.spec, row['family'], row['kind']), 'stock', False)

    def test_lower_only_warm_read_selects_the_actual_narrower_object(self):
        baseline = next(row for row in self.observer['results'] if row['kind'] == 'lower')
        changes = (
            lambda row: row['snapshots'][1].update(client_source=25),
            lambda row: row['snapshots'][1]['entries'][0].update(selected=False),
            lambda row: row['snapshots'][1]['entries'][0].update(client_source=24),
            lambda row: row['snapshots'][0].update(route=0),
            lambda row: row['snapshots'][1].update(failure_count=1),
            lambda row: row['snapshots'][0]['entries'][0].update(eligible=False),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = copy.deepcopy(baseline)
                mutate(row)
                validate_cache(row, workload(self.spec, row['family'], row['kind']), 'native')

    def test_outside_client_fetch_and_covered_client_selection_are_distinct(self):
        row = copy.deepcopy(self.observer['results'][0])
        snapshot = row['snapshots'][2]
        for entry in snapshot['entries']:
            entry['selected'] = entry['network'].endswith('/24')
        with self.assertRaisesRegex(ValueError, 'did not select the live narrower'):
            validate_cache(row, workload(self.spec, row['family'], row['kind']), 'native')

    def test_source_profiles_trust_and_live_route_controls_are_required(self):
        changes = (
            lambda record: record['results'].pop(),
            lambda record: record['results'][1].update(process=record['results'][0]['process']),
            lambda record: record['results'][1].update(anchor_sha256=record['results'][0]['anchor_sha256']),
            lambda record: record['source_sha256'].pop(next(iter(record['source_sha256']))),
            lambda record: record['results'][0]['route_controls'].pop(),
            lambda record: record['results'][0]['queries'][0]['options'].clear(),
            lambda record: record['results'][0].update(namespace=record['results'][0]['outer_namespace']),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                record = copy.deepcopy(self.observer)
                mutate(record)
                validate(record, 'observer', 'native', require_current=False)
        record = copy.deepcopy(self.original)
        record['results'][0]['replies'][0]['reply_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'common query or response'):
            validate(record, 'original', 'legacy', require_current=False)


if __name__ == '__main__':
    unittest.main()
