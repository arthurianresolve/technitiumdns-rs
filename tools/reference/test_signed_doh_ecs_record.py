import json
import unittest
from unittest.mock import patch

from observe_signed_doh_cache import check_cache

from reviewed_evidence import ARCHIVED_SIGNED_DOH
from signed_doh_ecs_record import (
    BASE, CLIENT_FIELDS, HOST, ORIGINAL, PEER_FIELDS, fixtures, observation_digest, verify,
)


def current_record(ecs, transport, role='stock'):
    name = f'resolver-validation-ecs-doh2-ip{transport}-ecs{ecs}-{role}-{ARCHIVED_SIGNED_DOH[:7]}.json'
    return json.loads((BASE / name).read_bytes())


class SignedDohTests(unittest.TestCase):
    def setUp(self):
        self.record = current_record(4, 4)
        trial = json.loads(ORIGINAL.read_bytes())['trials'][0]
        self.replies = [{k: row[k] for k in (*CLIENT_FIELDS, 'cache_lookup')} for row in trial['replies']]
        self.peer = [dict({k: row[k] for k in PEER_FIELDS}, transport='doh2', alpn='h2',
                          sni=HOST, listener='127.0.0.12:8854') for row in trial['peer']]
        self.trial = self.record['captures'][0]['runs'][0]
        self.assertEqual(self.trial['observation_sha256'], observation_digest(self.replies, self.peer))

    def rejects_changed_observations(self):
        self.trial['observation_sha256'] = observation_digest(self.replies, self.peer)
        with self.assertRaisesRegex(ValueError, 'client or peer observations differ'):
            verify(self.record, require_current=False)

    def test_missing_namespace_identity(self):
        self.record['captures'][0]['namespace'] = ''
        with self.assertRaisesRegex(ValueError, 'isolated namespaces'):
            verify(self.record, require_current=False)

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
                    verify(self.record, require_current=False)
                self.trial[field] = before


class SignedDohIpv6Tests(unittest.TestCase):
    def test_ipv6_socket_trace(self):
        record = current_record(4, 6)
        _, _, rust, _ = fixtures(4, 6)
        trial = rust['trials'][0]
        replies = [{k: row[k] for k in CLIENT_FIELDS} for row in trial['replies']]
        peer = [dict({k: row[k] for k in PEER_FIELDS}, transport='doh2', alpn='h2',
                     sni=HOST, listener='[::1]:8854') for row in trial['peer']]
        observed = record['captures'][0]['runs'][2]
        self.assertEqual(observed['observation_sha256'], observation_digest(replies, peer))
        with patch.dict(observed['peer_socket'], source='::1'):
            with self.assertRaisesRegex(ValueError, 'socket observation differs'):
                verify(record, require_current=False)
        for fields in (dict(source='::1'), dict(source='127.0.0.22'), dict(listener='127.0.0.12:8854')):
            with self.subTest(fields=fields), patch.dict(peer[0], fields):
                observed['observation_sha256'] = observation_digest(replies, peer)
                with self.assertRaisesRegex(ValueError, 'observations differ'):
                    verify(record, require_current=False)

    def test_observer_must_use_stock_socket_family(self):
        with self.assertRaisesRegex(ValueError, 'observer differs'):
            check_cache(current_record(6, 4, 'cache'), current_record(6, 6), require_current=False)

    def test_dnskey_subnet_and_full_uplink_are_rejected(self):
        record = current_record(6, 4)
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
                verify(record, require_current=False)


class SignedDohCacheTests(unittest.TestCase):
    def setUp(self):
        self.stock = current_record(6, 4)
        self.record = current_record(6, 4, 'cache')

    def test_selected_entry_matches_query_and_proof(self):
        for index, field, value in [(1, 'cached_hit', False), (2, 'network', '2001:db8::/32'),
                                    (4, 'proof', [[1, 'Secure'], [46, 'Indeterminate']]),
                                    (5, 'retry_set', True), (11, 'diagnostic', False),
                                    (11, 'stale_allowed', True)]:
            selected = self.record['snapshots'][0][index]['selected']
            with self.subTest(index=index, field=field), patch.dict(selected, {field: value}):
                with self.assertRaisesRegex(ValueError, 'selected cache entry differs'):
                    check_cache(self.record, self.stock, require_current=False)

    def test_one_missing_warm_read(self):
        self.record['snapshots'][0].pop()
        with self.assertRaisesRegex(ValueError, 'missing cache snapshots'):
            check_cache(self.record, self.stock, require_current=False)

    def test_stock_binary_cannot_supply_cache_observations(self):
        self.record['replay']['binary_sha256']['daemon'] = self.stock['binary_sha256']['daemon']
        with self.assertRaisesRegex(ValueError, 'stock daemon'):
            check_cache(self.record, self.stock, require_current=False)
