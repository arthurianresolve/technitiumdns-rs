"""Offline packet controls for recursive DO and the signed replay contract."""
from copy import deepcopy
import json
import unittest

from compare_native_routes import ROOT, observed_do, verify_upstream_do
from replay_authority import RD, query
from replay_signed_routes import candidate_reply
from replay_authority_forwarding import check_recursive_query
from replay_resolver_service import fixture


class RecursiveDo(unittest.TestCase):
    def test_recursive_observer_is_scoped(self):
        import replay_resolver_service as service
        from replay_recursive_service import recursive_observer
        from replay_authority_forwarding import hold
        prior = service.hold
        with self.assertRaisesRegex(ValueError, 'control'):
            with recursive_observer():
                self.assertIs(service.hold, hold)
                raise ValueError('control')
        self.assertIs(service.hold, prior)

    def test_signed_driver_checks_native_fallback_do(self):
        from unittest.mock import Mock, patch
        import replay_signed_routes as signed
        import replay_resolver_service as service

        def native_fallback():
            name = 'outside.example.com'
            peer = Mock()
            for bit in (True, False):
                wire = query(116, name, 1, RD, dnssec_ok=bit)
                peer.recvfrom.return_value = wire, ('127.0.0.1', 12345)
                with patch.object(service, 'receive'), patch.object(service, 'packet'):
                    if bit:
                        service.check_fallback(Mock(), peer, dnssec_ok=True)
                    else:
                        with self.assertRaisesRegex(ValueError, 'unexpected EDNS'):
                            service.check_fallback(Mock(), peer, dnssec_ok=True)
            peer.sendto.assert_called_once()

        with patch.object(signed, 'matrix', native_fallback), \
                patch.object(signed, 'signed_stale'), patch.object(signed, 'extended'):
            signed.main()

    def test_paired_route_review(self):
        report = json.loads((ROOT / 'evidence/s05/resolver-native-route-do-candidate.json').read_bytes())
        verify_upstream_do(report)
        for key, value in [('do', True), ('do', 0), ('id', 44001), ('peer', 'native')]:
            copy = deepcopy(report)
            copy['original_observation']['upstream_do'][0][key] = value
            with self.assertRaises(ValueError):
                verify_upstream_do(copy)
        report['candidate']['peer_query_counts']['default'] -= 1
        with self.assertRaises(ValueError):
            verify_upstream_do(report)

    def test_only_the_original_can_report_either_bit(self):
        name = 'probe.example.com'
        for bit in (False, True):
            wire = query(73, name, 1, RD, dnssec_ok=bit)
            self.assertIs(observed_do(dict(query_hex=wire.hex()), name), bit)
            if bit:
                check_recursive_query(wire, False)
            else:
                with self.assertRaises(ValueError):
                    check_recursive_query(wire, False)
        for invalid in (query(73, name, 1, RD, edns=False), wire[:-1], wire + b'X',
                        query(73, name, 1, RD | 16, dnssec_ok=True)):
            with self.assertRaises(ValueError):
                observed_do(dict(query_hex=invalid.hex()), name)

    def test_dau_is_specific_to_validating_tls(self):
        import struct
        dau = struct.pack('!HH5B', 5, 5, 8, 10, 13, 14, 15)
        for validate in (False, True):
            wire = query(1, 'a.example', 1, RD | (16 if validate else 0), dnssec_ok=True)
            for body in (b'', dau, dau * 2, dau[:-1], dau[:-1] + bytes([8]),
                         struct.pack('!HH', 8, 0), struct.pack('!HH', 12, 0)):
                packet = wire[:-2] + struct.pack('!H', len(body)) + body
                if body == (dau if validate else b''):
                    check_recursive_query(packet, validate, tls=True)
                else:
                    with self.assertRaises(ValueError):
                        check_recursive_query(packet, validate, tls=True)
                if body:
                    with self.assertRaises(ValueError):
                        check_recursive_query(packet, validate)

    def test_recursive_cd_and_do_are_independent(self):
        for validate in (False, True):
            for cd in (False, True):
                for do in (False, True):
                    wire = query(1, 'a.example', 1, RD | (16 if cd else 0), dnssec_ok=do)
                    if do and cd == validate:
                        check_recursive_query(wire, validate)
                    else:
                        with self.assertRaises(ValueError):
                            check_recursive_query(wire, validate)

    def test_reference_is_preserved_and_exceptions_are_narrow(self):
        for stem in ('iterative', 'validation'):
            _, report = fixture(stem)
            before = deepcopy(report)
            for row in report['trials']:
                for index, original in enumerate(row['replies']):
                    iterative = stem == 'iterative'
                    candidate = candidate_reply(row, index, iterative=iterative)
                    if row['validation'] or row['scenario'] == 'insecure_delegation':
                        self.assertEqual(dict(candidate, peer_queries=original['peer_queries']), original)
                    else:
                        self.assertEqual(candidate['answers'], [1, 46])
                        self.assertEqual(candidate['signatures'], [dict(type_covered=1, algorithm=15)])
                        self.assertIs(candidate['ad'], False)
                        for key in ('cd', 'rcode', 'addresses', 'phase', 'id'):
                            self.assertEqual(candidate[key], original[key])
                        expected_ede = list(original['ede'])
                        if iterative:
                            expected_ede.append({'code': 33, 'text': ''})
                        self.assertEqual(candidate['ede'], expected_ede)
            self.assertEqual(report, before)

    def test_unexpected_original_ad_fails_closed(self):
        _, report = fixture('validation')
        trial = next(row for row in report['trials'] if not row['validation'])
        trial['replies'][0]['ad'] = True
        with self.assertRaisesRegex(ValueError, 'baseline changed'):
            candidate_reply(trial, 0)
