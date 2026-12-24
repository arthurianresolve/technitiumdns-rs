"""Preserve checked and stale hit semantics in both cache observer generations."""
import hashlib
import json
import unittest

import cache_state_refresh as refresh
import observe_s05_cache as observer


class CacheOverlayTests(unittest.TestCase):
    def test_old_build_reproduces_its_exact_overlay(self):
        record = json.loads((observer.ROOT/'evidence/s05/cache-state-current/report.json').read_bytes())
        build = record['build']
        self.assertEqual(hashlib.sha256(refresh.rendered(build)).hexdigest(), build['observer']['overlay_sha256'])

    def test_all_current_hits_keep_their_limits(self):
        source = (observer.ROOT/observer.POOL).read_text()
        observed = observer.overlay(source, '')
        self.assertEqual(observed.count('.hit(limits)'), source.count('.hit(limits)'))
        self.assertEqual(observed.count('let hit = entry.hit(limits);'), 4)
        self.assertIn('let hit = state.cache[&selected].hit(limits);', observed)
        self.assertNotIn('.hit()', observed)

    def test_mixed_or_duplicate_call_sites_are_rejected(self):
        source = (observer.ROOT/observer.POOL).read_text()
        for changed in (source.replace('return Ok(entry.hit(limits));', 'return Ok(entry.hit());', 1),
                        source + 'return Ok(state.cache[&selected].hit());',
                        source.replace('state.cache[&selected].hit(limits)', 'unknown()')):
            with self.assertRaises(ValueError):
                observer.overlay(changed, '')
