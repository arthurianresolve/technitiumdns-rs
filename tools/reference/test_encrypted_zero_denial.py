"""Controls for encrypted denial workload identity, TLS observations and route selection."""

import copy
import json
import unittest

from runtime_test_fixture import verify_routes
from encrypted_zero_denial_case import ROOT, load_spec, profiles, route_index, runner_source
from verify_encrypted_zero_denial import FOLDER, connections, validate, validate_cache, validate_fallback, verify


class EncryptedZeroDenialSetupTests(unittest.TestCase):
    def test_frozen_parent_and_all_route_positions(self):
        spec = load_spec()
        self.assertEqual(len(list(profiles(spec))), 32)
        self.assertEqual(spec['positions'], ['default', 'conditional', 'native'])
        self.assertEqual([route_index(position) for position in spec['positions']], [0, 1, 2])
        self.assertEqual(spec['fallback']['ttl'], 0)
        self.assertNotEqual(spec['fallback']['name'], spec['fallback']['rule_name'])

    def test_original_default_and_forwarder_zone_overlays(self):
        original = (ROOT / 'tools/reference/ResolverValidation/Program.cs').read_text()
        for position in load_spec()['positions']:
            observed = runner_source(original, position)
            self.assertIn('runtime = Environment.Version.ToString()', observed)
            self.assertIn('server.DnssecValidation = validation;', observed)
            self.assertEqual('server.Forwarders =' in observed, position == 'default')
            self.assertEqual('server.AuthZoneManager.CreateForwarderZone' in observed, position != 'default')
        with self.assertRaises(ValueError):
            runner_source(original, 'unknown')

    def test_dot_accepts_an_absent_alpn_and_doh_requires_h2(self):
        query = dict(query_sha256='1' * 64, reply_sha256='2' * 64)
        exchange = dict(connection=0, transport='dot', **query)
        session = dict(connection=0, tls='TLSv1.3', alpn=None, source='127.0.0.1', requests=1)
        connections([session], [exchange], [query], 'dot')
        with self.assertRaises(ValueError):
            connections([session], [dict(exchange, transport='h2')], [query], 'doh')
        connections([dict(session, alpn='h2')], [dict(exchange, transport='h2')], [query], 'doh')

    def test_tls_and_exchange_identity_controls(self):
        query = dict(query_sha256='1' * 64, reply_sha256='2' * 64)
        baseline = dict(connection=0, tls='TLSv1.3', alpn='h2', source='127.0.0.1', requests=1)
        for field, value in (('tls', 'TLSv1.2'), ('alpn', None), ('source', '127.0.0.2'),
                             ('requests', False), ('connection', True)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                session = dict(baseline, **{field: value})
                connections([session], [dict(connection=0, transport='h2', **query)], [query], 'doh')
        with self.assertRaises(ValueError):
            connections([baseline], [dict(connection=1, transport='h2', **query)], [query], 'doh')


class EncryptedZeroDenialEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = load_spec()
        cls.stock = json.loads((FOLDER / 'stock-default.json').read_bytes())
        cls.original = json.loads((FOLDER / 'original-default.json').read_bytes())
        cls.observer = json.loads((FOLDER / 'observer-native.json').read_bytes())

    def test_complete_source_bound_matrix(self):
        self.assertEqual(verify(require_current=False), 288)
        self.assertEqual(verify_routes(verify), 288)

    def test_build_source_profile_and_isolation_controls(self):
        changes = (
            lambda record: record['results'].pop(),
            lambda record: record.update(position='native'),
            lambda record: record['results'][1].update(process=record['results'][0]['process']),
            lambda record: record['results'][0].update(namespace=record['results'][0]['outer_namespace']),
            lambda record: record['results'][0]['authority'].update(peer_queries=1),
            lambda record: record['build'].update(binary_sha256='0' * 64),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index):
                record = copy.deepcopy(self.stock)
                mutate(record)
                with self.assertRaises(ValueError):
                    validate(record, 'stock', 'default', require_current=False)
        original = copy.deepcopy(self.original)
        original['results'][0]['runtime'] = None
        with self.assertRaises(ValueError):
            validate(original, 'original', 'default', require_current=False)

    def test_named_route_is_checked_before_common_cache_rules(self):
        baseline = self.observer['results'][0]
        changes = (
            lambda row: row['snapshots'][0].update(route=0),
            lambda row: row['snapshots'][0]['entries'][0].update(route=1),
            lambda row: row['snapshots'][3].update(failure_count=False),
            lambda row: row['snapshots'][3]['entries'][-1].update(network='198.51.0.0/16'),
            lambda row: row['snapshots'].pop(),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index):
                row = copy.deepcopy(baseline)
                mutate(row)
                with self.assertRaises(ValueError):
                    validate_cache(row, self.spec, 'native')

    def test_working_default_and_competing_rule_controls_are_required(self):
        baseline = self.observer['results'][0]
        changes = (
            lambda row: row['route_controls'].pop(),
            lambda row: row['route_controls'][1].update(name=self.spec['fallback']['name']),
            lambda row: row['route_controls'][0].update(ttl=False),
            lambda row: row['fallback_queries'].append(dict(row['fallback_queries'][0])),
            lambda row: row['fallback_snapshots'][0].update(bytes=False),
            lambda row: row['fallback_snapshots'][1].update(route=0),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index):
                row = copy.deepcopy(baseline)
                mutate(row)
                with self.assertRaises(ValueError):
                    validate_fallback(row, 'observer', 'native', self.spec)


if __name__ == '__main__':
    unittest.main()
