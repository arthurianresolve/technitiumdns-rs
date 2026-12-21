import json
import unittest
from unittest.mock import patch

from observe_signed_doh_cache import check_cache

from reviewed_evidence import CURRENT_S05_RUNTIME
from signed_doh_ecs_record import (
    BASE, CLIENT_FIELDS, HOST, ORIGINAL, PEER_FIELDS, fixtures, observation_digest, verify,
)


class SignedDohTests(unittest.TestCase):
    def setUp(self):
        self.record = json.loads((BASE / f'resolver-validation-ecs-doh2-v4-{CURRENT_S05_RUNTIME[:7]}.json').read_bytes())
        trial = json.loads(ORIGINAL.read_bytes())['trials'][0]
        self.replies = [{k: row[k] for k in (*CLIENT_FIELDS, 'cache_lookup')} for row in trial['replies']]
        self.peer = [dict({k: row[k] for k in PEER_FIELDS}, transport='doh2', alpn='h2',
                          sni=HOST, listener='127.0.0.12:8854') for row in trial['peer']]
        self.trial = self.record['captures'][0]['runs'][0]
        self.assertEqual(self.trial['observation_sha256'], observation_digest(self.replies, self.peer))

    def rejects_changed_observations(self):
        self.trial['observation_sha256'] = observation_digest(self.replies, self.peer)
        with self.assertRaisesRegex(ValueError, 'client or peer observations differ'):
            verify(self.record)

    def test_missing_namespace_identity(self):
        self.record['captures'][0]['namespace'] = ''
        with self.assertRaisesRegex(ValueError, 'isolated namespaces'):
            verify(self.record)

    def test_wrong_sni(self):
        self.peer[0]['sni'] = 'other.example'
        self.rejects_changed_observations()

    def test_dnskey_contains_leaf_subnet(self):
        self.peer[1]['ecs_request'] = self.peer[0]['ecs_request']
        self.rejects_changed_observations()

    def test_valid_cd_answer_lost_ad(self):
        self.replies[0]['ad'] = False
        self.rejects_changed_observations()

    def test_additional_warm_query(self):
        self.replies[1]['peer_queries'] += 1
        self.rejects_changed_observations()

    def test_reused_process_or_anchor(self):
        other = self.record['captures'][1]['runs'][0]
        for field in ('pid', 'peer_pid', 'anchor_sha256'):
            with self.subTest(field=field):
                before = self.trial[field]
                self.trial[field] = other[field]
                with self.assertRaisesRegex(ValueError, 'process or anchor reused'):
                    verify(self.record)
                self.trial[field] = before


class SignedDohIpv6Tests(unittest.TestCase):
    def test_dnskey_subnet_and_full_uplink_are_rejected(self):
        record = json.loads((BASE / f'resolver-validation-ecs-doh2-v6-{CURRENT_S05_RUNTIME[:7]}.json').read_bytes())
        spec, _, rust, _ = fixtures(6)
        trial = rust['trials'][0]
        replies = [{k: row[k] for k in CLIENT_FIELDS} for row in trial['replies']]
        for kind in (1, 48):
            peer = [dict({k: row[k] for k in PEER_FIELDS}, transport='doh2', alpn='h2',
                         sni=HOST, listener=spec['peer']) for row in trial['peer']]
            index = next(i for i, row in enumerate(peer) if row['type'] == kind)
            peer[index]['ecs_request'] = dict(address='2001:db8:1:100::77', source=128, scope=0)
            record['captures'][0]['runs'][2]['observation_sha256'] = observation_digest(replies, peer)
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'observations differ'):
                verify(record)


class SignedDohCacheTests(unittest.TestCase):
    def setUp(self):
        self.stock = json.loads((BASE / f'resolver-validation-ecs-doh2-v6-{CURRENT_S05_RUNTIME[:7]}.json').read_bytes())
        self.record = json.loads((BASE / f'resolver-validation-ecs-doh2-cache-v6-{CURRENT_S05_RUNTIME[:7]}.json').read_bytes())

    def test_selected_entry_matches_query_and_proof(self):
        for index, field, value in [(1, 'cached_hit', False), (2, 'network', '2001:db8::/32'),
                                    (4, 'proof', [[1, 'Secure'], [46, 'Indeterminate']]),
                                    (5, 'retry_set', True), (11, 'diagnostic', False),
                                    (11, 'stale_allowed', True)]:
            selected = self.record['snapshots'][0][index]['selected']
            with self.subTest(index=index, field=field), patch.dict(selected, {field: value}):
                with self.assertRaisesRegex(ValueError, 'selected cache entry differs'):
                    check_cache(self.record, self.stock)

    def test_one_missing_warm_read(self):
        self.record['snapshots'][0].pop()
        with self.assertRaisesRegex(ValueError, 'missing cache snapshots'):
            check_cache(self.record, self.stock)

    def test_stock_binary_cannot_supply_cache_observations(self):
        self.record['replay']['binary_sha256']['daemon'] = self.stock['binary_sha256']['daemon']
        with self.assertRaisesRegex(ValueError, 'stock daemon'):
            check_cache(self.record, self.stock)
