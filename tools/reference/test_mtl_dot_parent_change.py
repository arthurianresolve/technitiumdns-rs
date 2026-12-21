import json
import unittest
from unittest.mock import patch

from mtl_dot_parent_change import CHILD_TTL, ROOT, SECOND, verify, verify_trial


class ParentChangeTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / 'evidence/s05/pq-dnssec-mtl-parent-change-a1dd2c7.json'
        self.record = json.loads(path.read_bytes())
        self.trial = self.record['trials'][0]
        self.rows = self.trial['replies']

    def test_published_ds_and_cold_controls(self):
        _, wrong, repaired = self.trial['parents']
        for target, changes, reason in [
            (wrong, dict(ds=repaired['ds']), 'authority DS'),
            (repaired, dict(serial=2), 'authority DS'),
            (self.rows[2], dict(ad=True), 'incorrect DS transition outcome'),
            (self.rows[3], dict(ede=[]), 'incorrect DS transition outcome'),
            (self.rows[4], dict(ad=0), 'incorrect DS transition outcome'),
            (self.rows[5]['signatures'][0], dict(path_sha256='0' * 64), 'incorrect DS transition outcome'),
        ]:
            with self.subTest(fields=list(changes)), patch.dict(target, changes):
                with self.assertRaisesRegex(ValueError, reason):
                    verify_trial(self.trial)

    def test_warm_and_expiry_reads_are_time_bounded(self):
        prime, warm, _, expired, _, _, recovered = self.rows
        for target, changes, reason in [
            (warm, dict(start_ns=self.trial['parents'][1]['finish_ns']), 'isolate the cache lifetime'),
            (warm, dict(ttl=[CHILD_TTL]), 'did not age'),
            (expired, dict(start_ns=prime['finish_ns'] + 7 * SECOND), 'preceded cache deadline'),
            (recovered, dict(start_ns=expired['finish_ns'] + 9 * SECOND), 'preceded cache deadline'),
        ]:
            with self.subTest(reason=reason), patch.dict(target, changes):
                with self.assertRaisesRegex(ValueError, reason):
                    verify_trial(self.trial)

    def test_missing_cold_control_or_reused_resolver(self):
        with patch.dict(self.trial, replies=self.rows[:2] + self.rows[3:]):
            with self.assertRaisesRegex(ValueError, 'publication schedule'):
                verify_trial(self.trial)
        pids = self.trial['pids']
        with patch.dict(self.trial, pids=[pids[0], pids[1], pids[1], pids[3]]):
            with self.assertRaisesRegex(ValueError, 'process identity'):
                verify(self.record, require_current=False)
