import json
import unittest
from unittest.mock import patch

from observe_bind_ecs_views import ROOT, check_snapshots, verify


class BindEcsCacheEvidenceTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / 'evidence/s05/resolver-bind-ecs-cache-7ea55cb.json'
        self.record = json.loads(path.read_bytes())

    def test_strict_warm_diagnostic_uses_its_own_scope(self):
        observer = self.record['families'][1]['observer']
        trial = next(row for row in observer['trials'] if row['scenario'] == 'mixed_bad_pq'
                     and row['strict'])
        row = trial['cache'][2]
        for field, value in [('route', 0), ('ttl', 60), ('stale_allowed', True), ('cached_hit', False)]:
            with self.subTest(field=field), patch.dict(row['selected'], {field: value}):
                with self.assertRaisesRegex(ValueError, 'selected BIND cache entry differs'):
                    check_snapshots(trial, 6)

    def test_missing_observer_read(self):
        trial = self.record['families'][0]['observer']['trials'][0]
        trial['cache'].pop()
        with self.assertRaisesRegex(ValueError, 'missing cache snapshots'):
            check_snapshots(trial, 4)

    def test_stock_executable_cannot_supply_cache_evidence(self):
        for pair in self.record['families']:
            pair['observer']['daemon_sha256'] = pair['stock']['daemon_sha256']
        with self.assertRaisesRegex(ValueError, 'stock or observer identity differs'):
            verify(self.record, require_current=False)
