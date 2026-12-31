"""Mutation controls for cross-scope current S05 daemon identity checks."""

import unittest

from verify_s05_current_scope_aggregate import validate_scope_pids


class CurrentScopeAggregateTests(unittest.TestCase):
    def setUp(self):
        self.scopes = {
            'cache_udp': list(range(1, 81)),
            'authority': list(range(81, 175)),
            'signed_ecs': list(range(175, 239)),
            'denial': [239, 240],
        }

    def test_disjoint_current_scope_processes_pass(self):
        result = validate_scope_pids(self.scopes)
        self.assertEqual(result['daemons'], 240)

    def test_process_reuse_across_scopes_is_rejected(self):
        self.scopes['denial'][0] = self.scopes['authority'][0]
        with self.assertRaisesRegex(ValueError, 'reused across authority and denial'):
            validate_scope_pids(self.scopes)

    def test_duplicate_process_inside_scope_is_rejected(self):
        self.scopes['signed_ecs'][0] = self.scopes['signed_ecs'][1]
        with self.assertRaisesRegex(ValueError, 'signed_ecs process identity count'):
            validate_scope_pids(self.scopes)

    def test_missing_scope_is_rejected(self):
        del self.scopes['denial']
        with self.assertRaisesRegex(ValueError, 'scope inventory'):
            validate_scope_pids(self.scopes)


if __name__ == '__main__':
    unittest.main()
