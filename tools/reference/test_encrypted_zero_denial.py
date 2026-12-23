"""Controls for encrypted denial workload identity, TLS observations and route selection."""

import copy
import unittest

from encrypted_zero_denial_case import ROOT, load_spec, profiles, route_index, runner_source
from verify_encrypted_zero_denial import connections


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


if __name__ == '__main__':
    unittest.main()
