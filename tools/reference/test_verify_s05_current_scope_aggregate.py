"""Mutation controls for cross-scope current S05 daemon identity checks."""

import json
from pathlib import Path
import unittest
from unittest.mock import patch

import verify_s05_current_scope_aggregate as aggregate
import verify_s05_gap_evidence as cache_gate
import s05_cache_builds as signed_cache
from verify_s05_current_scope_aggregate import validate_scope_pids


class CurrentScopeAggregateTests(unittest.TestCase):
    def setUp(self):
        self.scopes = {
            'cache_udp': list(range(1, 81)),
            'authority': list(range(81, 175)),
            'signed_ecs': list(range(175, 239)),
            'signed_udp_cache': list(range(239, 247)),
            'iterative_cache_boundary': list(range(247, 295)),
            'denial': [295, 296],
            'private_ecs_routes': list(range(297, 1017)),
        }

    def test_disjoint_current_scope_processes_pass(self):
        result = validate_scope_pids(self.scopes)
        self.assertEqual(result['daemons'], 1016)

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

    def test_private_route_process_reuse_is_rejected(self):
        self.scopes['private_ecs_routes'][0] = self.scopes['signed_ecs'][0]
        with self.assertRaisesRegex(ValueError, 'reused across signed_ecs and private_ecs_routes'):
            validate_scope_pids(self.scopes)

    def test_udp_process_ids_are_digest_bound_before_aggregation(self):
        victim = cache_gate.CURRENT / 'udp-reuse-stock-a.json'
        original_read = Path.read_bytes

        def altered(path):
            data = original_read(path)
            if path == victim:
                record = json.loads(data)
                record['trials'][0]['pid'] = 999999999
                return json.dumps(record).encode()
            return data

        with patch.object(Path, 'read_bytes', altered), \
                self.assertRaisesRegex(ValueError, 'current default cache and UDP reuse changed'):
            aggregate.cache_and_udp_pids()

    def test_archive_mode_aggregates_the_pinned_current_private_route_cohort(self):
        self.assertEqual(len(aggregate.private_ecs_pids(require_current=False)), 720)
        with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
            aggregate.private_ecs_pids(require_current=True)

    def test_archive_mode_aggregates_pinned_udp_and_iterative_cohorts(self):
        self.assertEqual(len(aggregate.signed_udp_cache_pids(require_current=False)), 8)
        self.assertEqual(len(aggregate.iterative_cache_pids(require_current=False)), 48)

    def test_private_route_process_ids_are_package_digest_bound(self):
        digests = dict(signed_cache.CURRENT_PRIVATE_ROUTE_DIGESTS)
        digests['private-routes'] = '0' * 64
        with patch.object(signed_cache, 'CURRENT_PRIVATE_ROUTE_DIGESTS', digests), \
                self.assertRaisesRegex(ValueError, 'signed cache input changed'):
            aggregate.private_ecs_pids(require_current=False)

    def test_signed_udp_process_ids_are_package_digest_bound(self):
        digests = dict(signed_cache.CURRENT_SIGNED_CACHE_DIGESTS)
        digests['udp-checked-ecs-cache'] = '0' * 64
        with patch.object(signed_cache, 'CURRENT_SIGNED_CACHE_DIGESTS', digests), \
                self.assertRaisesRegex(ValueError, 'signed cache input changed'):
            aggregate.signed_udp_cache_pids(require_current=False)


if __name__ == '__main__':
    unittest.main()
