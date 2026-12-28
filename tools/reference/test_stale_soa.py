"""Offline checks for Q027 and the SOA ownership decision during refresh."""

import copy
import unittest

from capture_stale_soa import ROOT, validate
from denial_replay import pinned


REPORT = ROOT / 'evidence/s05/retry-and-soa/report.json.gz'
DIGEST = 'd28d6d38e611c63b43a23c49d0ad3353720bef69eb40006123f98476594b0048'


class StaleSoaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = pinned(REPORT, DIGEST)

    def test_paired_results(self):
        expected = dict(original_processes=4, rust_processes=12, paired_replies=36, different=6)
        self.assertEqual(validate(self.report, require_current=False), expected)

    def reject(self, change, reason):
        report = copy.deepcopy(self.report)
        change(report['profiles'][0])
        with self.assertRaisesRegex(ValueError, reason):
            validate(report, require_current=False)

    def test_fixture_and_original(self):
        self.reject(lambda p: p['inputs'].update(negative_zone='example'), 'schedule')
        self.reject(lambda p: p['original']['provenance']['assemblies'].pop(), 'provenance')
        self.reject(lambda p: p['original']['trials'][1]['published'].update(rcode=0), 'effective cache')
        self.reject(lambda p: p['original']['trials'][2].update(next_peer_queries=1), 'warm peer')
        self.reject(lambda p: p['original']['trials'][1]['peer'].pop(), 'peer refresh')

    def test_rust_controls(self):
        self.reject(lambda p: p['rust'].pop(), 'repeat')
        self.reject(lambda p: p['rust'][0][0].update(pid=p['original']['processes'][0]), 'process')
        self.reject(lambda p: p['rust'][0][0].update(authority_sha256='0' * 64), 'local authority')
        self.reject(lambda p: p['rust'][0][1]['replies']['first'].update(ede=[]), 'client answer')
        self.reject(lambda p: p['rust'][0][2]['replies']['next']['records'][0].update(ttl=30), 'TTL')
        self.reject(lambda p: p['rust'][1][1]['final'].update(refresh_failures=True), 'peer work')
        self.reject(lambda p: p['rust'][1][2]['events'].pop(5), 'peer order')
