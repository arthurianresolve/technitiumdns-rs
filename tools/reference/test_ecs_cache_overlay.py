"""Both ECS observers must instrument the method used by the native resolver."""

import unittest

import observe_bind_ecs_views as bind
import observe_signed_doh_cache as doh


class CacheOverlay(unittest.TestCase):
    def setUp(self):
        self.pool = (bind.ROOT / bind.POOL).read_text()
        self.probe = (bind.ROOT / bind.PROBE).read_text()

    def test_both_probes_pass_the_original_request_and_server_limit(self):
        for module in (bind, doh):
            with self.subTest(probe=module.PROBE):
                probe = (bind.ROOT / module.PROBE).read_text()
                result = bind.overlay(self.pool, probe) if module is bind else doh.overlay(doh.POOL, self.pool, probe)
                self.assertEqual(result.count('pub async fn lookup_with_request('), 1)
                self.assertIn('#[cfg(test)]\n    pub async fn lookup_with_address(', result)
                self.assertIn('self.lookup_inner(key, address, Some(request), server_limit, ingress_deadline)', result)
                self.assertIn('.lookup_before_observation(key.clone(), address, ingress_deadline, request, server_limit)',
                              result)

    def test_legacy_address_overlay_is_byte_identical(self):
        source = '    pub async fn lookup_with_address(\n'
        expected = '    async fn lookup_before_observation(\n\n' + self.probe
        self.assertEqual(bind.overlay(source, self.probe), expected)

    def test_missing_ambiguous_or_changed_production_method_is_rejected(self):
        for source in (self.pool.replace('lookup_with_request', 'other'), self.pool * 2,
                       self.pool.replace('server_limit: u16', 'server_limit: usize')):
            with self.assertRaises(ValueError):
                bind.overlay(source, self.probe)
        with self.assertRaises(ValueError):
            bind.overlay(self.pool, self.probe.replace('key.clone()', 'key'))
