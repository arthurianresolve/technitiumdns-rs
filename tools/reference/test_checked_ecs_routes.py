"""Adversarial controls for source identity, CD partitions and route witnesses."""

import copy
import json
import unittest

from runtime_test_fixture import verify_routes
from checked_ecs_routes_case import ROOT, load_spec, profiles, runner_source
from verify_checked_ecs_routes import FOLDER, validate, validate_cache, validate_fallback, validate_replies, verify


class CheckedEcsRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = load_spec()
        cls.stock = json.loads((FOLDER / 'stock-default.json').read_bytes())
        cls.original = json.loads((FOLDER / 'original-legacy.json').read_bytes())
        cls.observer = json.loads((FOLDER / 'observer-native.json').read_bytes())

    def test_complete_source_bound_matrix(self):
        self.assertEqual(verify(require_current=False), 292)
        self.assertEqual(verify_routes(verify), 292)

    def test_default_and_original_forwarder_zone_are_distinct(self):
        source = (ROOT / 'tools/reference/ResolverValidation/Program.cs').read_text()
        for position in [*self.spec['positions'], 'legacy']:
            observed = runner_source(source, position)
            self.assertEqual('server.Forwarders =' in observed, position == 'default')
            self.assertEqual('server.AuthZoneManager.CreateForwarderZone' in observed, position != 'default')
            self.assertIn('"udp" => DnsTransportProtocol.Udp', observed)
            self.assertIn('"tcp" => DnsTransportProtocol.Tcp', observed)
            self.assertIn('server.DnssecValidation = validation;', observed)
        self.assertEqual(len(list(profiles(self.spec, 'legacy'))), 4)
        self.assertEqual(len(list(profiles(self.spec, 'native'))), 32)
        with self.assertRaises(ValueError):
            runner_source(source, 'unknown')

    def test_unchecked_ad_and_diagnostics_cannot_be_substituted(self):
        changes = (
            lambda row: row['replies'][0].update(ad=True),
            lambda row: row['replies'][0].update(ad=0),
            lambda row: row['replies'][0]['ede'].clear(),
            lambda row: row['replies'][4].update(peer_queries=9),
            lambda row: row['replies'][0]['answers'][1].update(independently_valid=False),
            lambda row: row['replies'][0].update(query_sha256='0' * 64),
            lambda row: row['replies'][0]['answers'][0].update(ttl=54),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = copy.deepcopy(self.stock['results'][0])
                mutate(row)
                validate_replies(row, self.spec, 'stock')

    def test_invalid_checked_answer_and_cd_diagnostics_are_independent(self):
        baseline = next(row for row in self.stock['results'] if row['scenario'] == 'altered_signature_ecs')
        changes = (
            lambda row: row['replies'][0].update(ede=[dict(code=6, text='Attack detected! lab.example.com A IN')]),
            lambda row: row['replies'][4].update(rcode=0),
            lambda row: row['replies'][4]['answers'].append(dict(row['replies'][0]['answers'][0])),
            lambda row: row['replies'][5]['ede'].pop(),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = copy.deepcopy(baseline)
                mutate(row)
                validate_replies(row, self.spec, 'stock')

    def test_missing_profiles_sources_and_original_identity_are_rejected(self):
        changes = (
            lambda record: record['results'].pop(),
            lambda record: record['results'][1].update(process=record['results'][0]['process']),
            lambda record: record['source_sha256'].pop(next(iter(record['source_sha256']))),
            lambda record: record['results'][0].update(namespace=record['results'][0]['outer_namespace']),
            lambda record: record['build'].update(binary_sha256='0' * 64),
            lambda record: record['results'][0]['queries'][0].update(do=False),
            lambda record: record['results'][0]['queries'][3].update(ecs=dict(address='198.51.100.0', source=24, scope=0)),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                record = copy.deepcopy(self.stock)
                mutate(record)
                validate(record, 'stock', 'default', require_current=False)
        record = copy.deepcopy(self.original)
        record['results'][0]['loaded_assemblies'] = None
        with self.assertRaises(ValueError):
            validate(record, 'original', 'legacy', require_current=False)

    def test_cd_partitions_route_selection_and_answer_verdict_are_separate(self):
        changes = (
            lambda row: row['snapshots'][4]['entries'][1].update(unchecked=True),
            lambda row: row['snapshots'][0].update(route=0),
            lambda row: row['snapshots'][3]['entries'][-1].update(route=1),
            lambda row: row['snapshots'][5].update(ecs='198.51.101.0/24'),
            lambda row: row['snapshots'][4].update(failure_count=1),
            lambda row: row['snapshots'][0]['entries'][0].update(charge=0),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = copy.deepcopy(self.observer['results'][0])
                mutate(row)
                validate_cache(row, self.spec, 'native')
        row = copy.deepcopy(next(row for row in self.observer['results'] if row['scenario'] == 'altered_signature_ecs'))
        entry, = [entry for entry in row['snapshots'][4]['entries'] if not entry['unchecked']]
        entry['stale_allowed'] = True
        with self.assertRaises(ValueError):
            validate_cache(row, self.spec, 'native')

    def test_working_competing_routes_and_tls_bindings_are_required(self):
        baseline = next(row for row in self.observer['results'] if row['transport'] == 'doh')
        changes = (
            lambda row: row['route_controls'].pop(),
            lambda row: row['fallback_queries'][0].update(name=self.spec['name']),
            lambda row: row['fallback_snapshots'][1].update(route=0),
            lambda row: row['fallback_connections'][0].update(alpn=None),
            lambda row: row['fallback_exchanges'][0].update(connection=100),
            lambda row: row['route_controls'][0].update(ttl=False),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = copy.deepcopy(baseline)
                mutate(row)
                validate_fallback(row, 'observer', 'native', self.spec)


if __name__ == '__main__':
    unittest.main()
