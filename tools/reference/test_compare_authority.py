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
