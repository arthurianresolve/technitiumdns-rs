"""Regression controls for paired S06 measurements."""
import copy
import json
import unittest

from compare_authority import FROZEN, check_original, match, response
from replay_authority import CASES, FIRST_ID, query


class AuthorityControls(unittest.TestCase):
    def setUp(self):
        self.report = json.loads(FROZEN.read_bytes())
        self.rows = self.report['cases']

    def test_silent_peer_does_not_prove_cache_hit_skipped_resolver(self):
        warm = self.rows[1]
        self.assertEqual(warm['peers'], [])
        warm['dispatch'] = 0
        with self.assertRaisesRegex(ValueError, '41002 resolver entry'):
            check_original(self.report)

    def test_missing_local_observation_is_not_zero(self):
        self.rows[2]['dispatch'] = None
        with self.assertRaisesRegex(ValueError, '41003 resolver entry'):
            check_original(self.report)

    def test_cached_control_cannot_replace_cold_start(self):
        self.rows[2]['cache_before'] = '192.0.2.9'
        with self.assertRaisesRegex(ValueError, '41003 cache'):
            check_original(self.report)

    def test_missing_or_duplicated_reply(self):
        with self.assertRaisesRegex(ValueError, 'missing authority reply'):
            match(self.rows, self.rows[:-1])
        candidate = copy.deepcopy(self.rows)
        candidate[3] = candidate[2]
        with self.assertRaisesRegex(ValueError, '41004 id'):
            match(self.rows, candidate)

    def test_check_ids_before_ignoring_peer_randomness(self):
        _, name, kind, flags = CASES[0]
        request = query(FIRST_ID, name, kind, flags)
        reply = query(FIRST_ID + 1, name, kind, flags | 0x8000)
        row = dict(query_hex=request.hex(), response_hex=reply.hex())
        with self.assertRaisesRegex(ValueError, 'uncorrelated reply'):
            response(row, name, kind, flags)


class UpstreamQueryControls(unittest.TestCase):
    @staticmethod
    def peer(name, peer, address, dnssec_ok):
        import socket
        import struct

        child = peer == 'child'
        request = query(1234, name, 1, 0 if child else 0x100, dnssec_ok=dnssec_ok)
        question = query(1234, name, 1, 0, edns=False)[12:]
        header = struct.pack('!6H', 1234, 0x8400 if child else 0x8180, 1, 1, 0, 0)
        answer = struct.pack('!HHHIH', 0xc00c, 1, 1, 60, 4) + socket.inet_aton(address)
        return dict(peer=peer, query_hex=request.hex(), response_hex=(header + question + answer).hex())

    def test_referral_upstream_do_depends_on_implementation_and_peer(self):
        from unittest.mock import patch
        import compare_referral as referral

        for original in (True, False):
            for peer, name in [('native', referral.FWD), ('default', referral.OUTSIDE),
                               ('child', referral.CHILD)]:
                context = (referral.CLIENTS[0], True, name, 'cold')
                row = dict(id=referral.FIRST, case_id=referral.CASE, client=context[0], rd=True,
                           name=name, phase='cold', dispatch_ids=[], cache_before=None, cache_after=None,
                           query_hex=query(referral.FIRST, name, 1, 0x100).hex(),
                           response_hex=query(referral.FIRST, name, 1, 0x8180).hex())
                expected = not original and peer != 'child'
                with self.subTest(original=original, peer=peer), patch.object(
                        referral, 'cases', return_value=[context]):
                    row['upstream'] = [self.peer(name, peer, referral.PEERS[peer], expected)]
                    referral.normalize([row], original)
                    row['upstream'] = [self.peer(name, peer, referral.PEERS[peer], not expected)]
                    with self.assertRaisesRegex(ValueError, '1234 input drift'):
                        referral.normalize([row], original)

    def test_admission_upstream_do_depends_on_implementation(self):
        from unittest.mock import patch
        import compare_native_admission as admission

        name = admission.WARM
        step = dict(id=45001, case_id=admission.FIRST, transport='udp', dispatch_ids=[45001],
                    query_hex=query(45001, name, 1, 0x100).hex(), response_hex=None)
        with patch.object(admission, 'NAMES', [name]):
            for original in (True, False):
                step['upstream'] = [self.peer(name, 'default', '192.0.2.9', not original)]
                admission.normalize(dict(steps=[step]), original)
                step['upstream'] = [self.peer(name, 'default', '192.0.2.9', original)]
                with self.assertRaisesRegex(ValueError, '1234 input drift'):
                    admission.normalize(dict(steps=[step]), original)
