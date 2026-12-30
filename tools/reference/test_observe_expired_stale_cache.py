"""Negative controls for a paired S05-FAILURE-001 daemon capture."""

import copy
import json
import unittest

from observe_expired_stale_cache import EVIDENCE, INPUT, REFERENCE, ROOT, check_runs


class ExpiredStaleCacheTests(unittest.TestCase):
    def test_inconsistent_capture_is_rejected(self):
        path = ROOT / EVIDENCE / 'resolver-expired-stale-cache-fc3cce9.json'
        runs = json.loads(path.read_bytes())['runs']
        spec = json.loads((ROOT / INPUT).read_bytes())
        expected = json.loads((ROOT / REFERENCE).read_bytes())['observation']['replies']
        check_runs(runs, spec, expected)
        for keys, value, reason in [
            ((2, 'snapshots'), [], 'expected prime, failure and recovery'),
            ((2, 'snapshots', 1, 'bytes'), 1204, 'expired entry or byte charge'),
            ((2, 'snapshots', 1, 'bytes'), False, 'noninteger publication field'),
            ((2, 'snapshots', 1, 'ordered_key'), True, 'positive cache membership'),
            ((2, 'snapshots', 2, 'ordered_key'), False, 'positive cache membership'),
            ((2, 'snapshots', 1, 'failure_order'), True, 'noninteger publication field'),
            ((2, 'snapshots', 1, 'ordered_failure_key'), False, 'failure cache membership'),
            ((2, 'snapshots', 1, 'failure', 'servfail_peer'), None, 'typed caller failure'),
            ((2, 'snapshots', 1, 'failure', 'remaining_ms'), 0, 'typed caller failure'),
            ((2, 'snapshots', 2, 'entry', 'retry_active'), True, 'fresh cache entry'),
            ((2, 'snapshots', 2, 'pid'), runs[0]['pid'], 'publication process'),
            ((0, 'replies', 'recovered', 'ttl'), 1, 'wire outcome'),
            ((0, 'replies', 'recovered', 'ttl'), float(expected['recovered']['ttl']), 'wire outcome'),
            ((0, 'replies', 'warm', 'rcode'), False, 'wire outcome'),
        ]:
            with self.subTest(keys=keys):
                changed = copy.deepcopy(runs)
                item = changed
                for key in keys[:-1]:
                    item = item[key]
                item[keys[-1]] = value
                with self.assertRaisesRegex(ValueError, reason):
                    check_runs(changed, spec, expected)
