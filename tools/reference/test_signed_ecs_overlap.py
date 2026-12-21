import json
import unittest
from unittest.mock import patch

from check_signed_ecs_overlap import ROOT, check_trial


class SignedEcsOverlapTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / 'evidence/s05/resolver-signed-ecs-overlap-58c9b2c.json'
        self.trial = json.loads(path.read_bytes())['observer']['trials'][0]

    def test_rejects_broad_entry_while_narrow_is_live(self):
        with patch.dict(self.trial['cache'][4]['selected'], network='198.51.100.0/24', scope=24):
            with self.assertRaisesRegex(ValueError, 'selected cache entry differs'):
                check_trial(self.trial, True)

    def test_expiry_lookup_must_follow_narrow_lifetime(self):
        end_of_overlap = self.trial['replies'][5]['elapsed_ms']
        with patch.dict(self.trial['replies'][6], elapsed_ms=end_of_overlap):
            with self.assertRaisesRegex(ValueError, 'expiry read preceded narrow TTL'):
                check_trial(self.trial, True)

    def test_rejects_extra_peer_work_on_overlap_read(self):
        with patch.dict(self.trial['replies'][4], peer_queries=len(self.trial['queries']) + 1):
            with self.assertRaisesRegex(ValueError, 'lookup contacted the peer'):
                check_trial(self.trial, True)

    def test_requires_deletion_of_expired_entry(self):
        with patch.dict(self.trial['cache'][-1], entries=3):
            with self.assertRaisesRegex(ValueError, 'selected cache entry differs'):
                check_trial(self.trial, True)
