import json
import unittest
from unittest.mock import patch

from check_mtl_ksk import ROOT, TTL, verify_trial


class KskRolloverTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / 'evidence/s05/pq-dnssec-mtl-ksk-3851edd.json'
        self.trial = json.loads(path.read_bytes())['trials'][0]
        self.phases = self.trial['phases']

    def test_parent_cutover_and_retired_signature(self):
        _, _, both, cut, retired, replacement = self.phases
        for target, changes, reason in [
            (cut['authority'], dict(ds=both['authority']['ds']), 'served parent DS'),
            (retired['authority'], dict(sigs=replacement['authority']['sigs']), 'child keys or signature'),
            (retired['clients'][0][0], dict(ad=True), 'incorrect client validation'),
            (retired['clients'][1][2], dict(ede=[]), 'incorrect client validation'),
            (replacement['clients'][0][1], dict(keys=cut['authority']['keys']), 'incorrect client validation'),
        ]:
            with self.subTest(fields=list(changes)), patch.dict(target, changes):
                with self.assertRaisesRegex(ValueError, reason):
                    verify_trial(self.trial)

    def test_restart_and_post_expiry_read(self):
        _, prepublish, both, *_ = self.phases
        for changes, reason in [
            (dict(pids=prepublish['pids']), 'overlap restart'),
            (dict(clients=both['clients'][:1]), 'client count'),
            (dict(start_ns=prepublish['finish_ns'] + TTL * 1_000_000_000 - 1), 'cache lifetime'),
        ]:
            with self.subTest(reason=reason), patch.dict(both, changes):
                with self.assertRaisesRegex(ValueError, reason):
                    verify_trial(self.trial)

    def test_substituted_signature_and_ecs(self):
        cut = self.phases[3]['clients'][1]
        for target, changes, reason in [
            (cut[1]['sigs'][0], dict(path_sha256='0' * 64), 'returned signature'),
            (cut[0], dict(rcode=False), 'incorrect client validation'),
            (cut[2]['ecs'], dict(source=24), 'incorrect client validation'),
            (cut[0], dict(repeated_ladder_bytes=2524), 'response sections'),
        ]:
            with self.subTest(fields=list(changes)), patch.dict(target, changes):
                with self.assertRaisesRegex(ValueError, reason):
                    verify_trial(self.trial)
