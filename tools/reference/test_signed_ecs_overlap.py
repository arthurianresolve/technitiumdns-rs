import json
import unittest
from unittest.mock import patch

from check_signed_ecs_overlap import ROOT, check_scoped, check_trial, verify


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


class SignedDohEcsTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / 'evidence/s05/resolver-signed-ecs-doh-exact-84b98c6.json'
        self.record = json.loads(path.read_bytes())
        self.trial = self.record['observer']['trials'][0]

    def test_requires_http2_observation_for_doh(self):
        with patch.dict(self.trial['queries'][0], transport='dot'):
            with self.assertRaisesRegex(ValueError, 'peer source or transport differs'):
                verify(self.record, require_current=False, require_wire=False)

    def test_shorter_and_capped_client_queries_must_miss_exact_entry(self):
        replies = self.trial['replies']
        for index in (2, 3):
            with self.subTest(index=index), patch.dict(replies[index], peer_queries=replies[index - 1]['peer_queries']):
                with self.assertRaisesRegex(ValueError, 'lookup peer work differs'):
                    check_scoped(self.trial, True, 'h2', 'exact')

    def test_final_query_must_prefer_covering_entry(self):
        exact = self.trial['cache'][0]['selected'].copy()
        exact['cached_hit'] = True
        with patch.dict(self.trial['cache'][4], selected=exact):
            with self.assertRaisesRegex(ValueError, 'selected cache entry differs'):
                check_scoped(self.trial, True, 'h2', 'exact')


class SignedEcsWireTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / 'evidence/s05/resolver-signed-ecs-overlap-dot-999407e.json'
        self.trial = json.loads(path.read_bytes())['observer']['trials'][0]

    def test_requires_full_client_source_on_overlap_reads(self):
        row = self.trial['replies'][4]
        with patch.dict(row, source=25):
            with self.assertRaisesRegex(ValueError, 'client ECS source differs'):
                check_trial(self.trial, True, require_wire=True)

    def test_requires_peer_validation_flags(self):
        query = self.trial['queries'][0]
        for flag in ('rd', 'cd', 'do'):
            for value in (False, 1, None):
                with self.subTest(flag=flag, value=value), patch.dict(query, {flag: value}):
                    if value is None:
                        del query[flag]
                    with self.assertRaisesRegex(ValueError, 'peer validation flags differ'):
                        check_trial(self.trial, True, require_wire=True)

    def test_requires_explicit_transport_for_current_dot(self):
        query = self.trial['queries'][0]
        with patch.dict(query):
            del query['transport']
            with self.assertRaisesRegex(ValueError, 'peer source or transport differs'):
                check_trial(self.trial, True, require_wire=True)


class SignedEcsZeroCapTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / 'evidence/s05/resolver-signed-ecs-dot-zero-cap-5747c30.json'
        self.trial = json.loads(path.read_bytes())['observer']['trials'][0]

    def test_requires_an_empty_address_on_the_peer_option(self):
        leaf = next(row for row in self.trial['queries'] if row['type'] == 'A')
        with patch.dict(leaf, ecs_wire=leaf['ecs_wire'] + '00'):
            with self.assertRaisesRegex(ValueError, 'only family and zero prefixes'):
                check_scoped(self.trial, True, 'dot', 'zero-cap', require_wire=True)

    def test_requires_silence_on_an_explicit_source_zero_hit(self):
        reply = self.trial['replies'][2]
        with patch.dict(reply, peer_queries=reply['peer_queries'] + 1):
            with self.assertRaisesRegex(ValueError, 'lookup peer work differs'):
                check_scoped(self.trial, True, 'dot', 'zero-cap', require_wire=True)

    def test_requires_the_covering_cache_entry(self):
        selected = self.trial['cache'][2]['selected']
        with patch.dict(selected, covering=False):
            with self.assertRaisesRegex(ValueError, 'selected cache entry differs'):
                check_scoped(self.trial, True, 'dot', 'zero-cap', require_wire=True)
