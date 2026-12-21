import json
import unittest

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
