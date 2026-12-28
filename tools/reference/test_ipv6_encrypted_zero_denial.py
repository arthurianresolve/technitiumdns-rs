"""Controls for IPv6 denial provenance, independent inputs and selected cache state."""

import copy
import json
import unittest

from runtime_test_fixture import verify_routes
import verify_ipv6_encrypted_zero_denial as evidence


class Ipv6DenialControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = {(role, p): json.loads((evidence.FOLDER / f'{role}-{p}.json').read_bytes())
                       for role in ('original', 'stock', 'observer') for p in evidence.case.load_spec()['positions']}
        cls.controls = {p: json.loads((evidence.FOLDER / f'control-{p}.json').read_bytes())
                        for p in evidence.case.load_spec()['positions']}
        cls.spec = evidence.case.load_spec()

    def test_complete_source_bound_extension_and_fresh_original_controls(self):
        self.assertEqual(evidence.verify(require_current=False), 384)
        self.assertEqual(verify_routes(evidence.verify), 384)
        for p in self.spec['positions']:
            self.assertEqual(evidence.compare_originals(self.records['original', p], self.controls[p], ipv6=True)
                             ['client_replies'], 192)

    def test_independent_original_input_bytes_cannot_be_substituted(self):
        record = copy.deepcopy(self.records['original', 'default'])
        record['results'][0]['replies'][0]['wire_sha256']['query'] = '0' * 64
        with self.assertRaises(ValueError):
            evidence.compare_originals(record, self.controls['default'], ipv6=True)

    def test_stock_and_observer_must_use_the_same_independent_inputs(self):
        stock = copy.deepcopy(self.records['stock', 'default'])
        stock['results'][0]['replies'][0]['wire_sha256']['query'] = '0' * 64
        with self.assertRaises(ValueError):
            evidence.validate_candidates(self.records['original', 'default'], stock,
                                         self.records['observer', 'default'])

    def test_physical_listener_family_source_and_port_are_required(self):
        baseline = self.records['stock', 'default']['results'][0]
        for change in (lambda r: r['physical_upstreams'][0].update(socket_family=2),
                       lambda r: r['physical_upstreams'][1].update(port=8854),
                       lambda r: r['queries'][0].update(source='127.0.0.1')):
            row = copy.deepcopy(baseline)
            change(row)
            with self.assertRaises(ValueError):
                evidence.physical(row)

    def test_ipv4_peer_or_session_source_cannot_claim_ipv6(self):
        record = copy.deepcopy(self.records['stock', 'default'])
        record['results'][0]['connections'][0]['source'] = '127.0.0.1'
        with self.assertRaises(ValueError):
            evidence.shared.validate(record, 'stock', 'default', evidence.case)

    def test_zero_denial_ttl_and_live_sibling_selection_are_independent(self):
        for change in (lambda r: r['replies'][3]['authority'][0].update(ttl=30),
                       lambda r: r['replies'][-1]['answers'][0].update(address='192.0.2.254')):
            row = copy.deepcopy(self.records['stock', 'default']['results'][0])
            change(row)
            with self.assertRaises(ValueError):
                evidence.shared.base.validate_replies(row, self.spec, 'stock')

    def test_peer_disclosure_keeps_the_declared_cap(self):
        row = copy.deepcopy(self.records['stock', 'default']['results'][0])
        next(q for q in row['queries'] if q['ecs'] is not None)['ecs']['source'] = 1
        with self.assertRaises(ValueError):
            evidence.shared.base.validate_replies(row, self.spec, 'stock')

    def test_named_route_and_competing_controls_cannot_be_dropped(self):
        row = copy.deepcopy(self.records['observer', 'native']['results'][0])
        row['snapshots'][0]['route'] = 0
        with self.assertRaises(ValueError):
            evidence.shared.validate_cache(row, self.spec, 'native')
        row = copy.deepcopy(self.records['observer', 'native']['results'][0])
        row['route_controls'].pop()
        with self.assertRaises(ValueError):
            evidence.shared.validate_fallback(row, 'observer', 'native', self.spec)

    def test_profiles_source_and_original_retained_state_are_bound(self):
        for change in (lambda r: r['results'].pop(),
                       lambda r: r['source_sha256'].pop(next(iter(r['source_sha256'])))):
            record = copy.deepcopy(self.records['original', 'default'])
            change(record)
            with self.assertRaises(ValueError):
                evidence.shared.validate(record, 'original', 'default', evidence.case)
        record = copy.deepcopy(self.records['original', 'default'])
        next(r for r in record['results'][0]['retained'][-1] if r['type'] == 'A')['address'] = '192.0.2.254'
        with self.assertRaises(ValueError):
            evidence.shared.base.validate_original_cache(record['results'][0], self.spec)


if __name__ == '__main__':
    unittest.main()
