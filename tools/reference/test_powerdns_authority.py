import copy
import json
import unittest
from unittest.mock import patch

from check_powerdns_authority import ROOT, check_clients, check_direct, check_observer, verify


class PowerDnsAuthorityTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / 'evidence/s05/pq-dnssec-powerdns-authority-efa2883.json'
        self.record = json.loads(path.read_bytes())
        self.rows = {pair[0]['scenario']: pair[0] for pair in self.record['pairs']}

    def test_denial_and_mixed_policy(self):
        row = self.rows['mixed_bad_pq']
        with patch.dict(row['direct']['denial'], nsecs=[['example.test', 'example.test', 60]]):
            with self.assertRaisesRegex(ValueError, 'NSEC owner or successor'):
                check_direct(row)
        for index, changes in [(0, dict(ad=False)), (6, dict(rcode=0, ad=True, ede=[])),
                               (8, dict(rcode=2)), (9, dict(ad=True))]:
            with self.subTest(index=index), patch.dict(row['clients'][index], changes):
                with self.assertRaisesRegex(ValueError, 'disposition'):
                    check_clients(row)

    def test_parent_ds_and_served_signature(self):
        row = self.rows['bad_ds']
        with patch.dict(row['public'], ds=self.rows['valid']['public']['ds']):
            with self.assertRaisesRegex(ValueError, 'parent DS digest'):
                check_direct(row)
        sig = row['direct']['leaf']['signatures'][0]
        with patch.dict(sig, sha256='0' * 64):
            with self.assertRaisesRegex(ValueError, 'public signature differs'):
                check_direct(row)

    def test_fallback_and_warm_observer(self):
        row = self.rows['online']
        for value in (False, None, 0.0):
            with self.subTest(value=value), patch.dict(row['initial_counts'], {'udp-queries': value}):
                with self.assertRaisesRegex(ValueError, 'missing observer baseline'):
                    check_observer(row)
        # Change transport attribution in both witnesses so their totals still agree.
        counts = copy.deepcopy(row['counts'])
        for sample in counts[1:]:
            sample['udp-queries'] += 1
            sample['tcp-queries'] -= 1
        queries = copy.deepcopy(row['queries'])
        queries[6][0] = 'udp'
        with patch.dict(row, counts=counts, queries=queries):
            with self.assertRaisesRegex(ValueError, 'missing UDP to TCP'):
                check_observer(row)

        counts = copy.deepcopy(row['counts'])
        for sample in counts[2:]:
            sample['udp-queries'] += 1
        pos = sum(row['counts'][1].values())
        queries = row['queries'][:pos] + [row['queries'][5]] + row['queries'][pos:]
        with patch.dict(row, counts=counts, queries=queries):
            with self.assertRaisesRegex(ValueError, 'warm leaf reached'):
                check_observer(row)

    def test_independent_native_signing_keys(self):
        first, repeat = self.record['pairs'][0]
        with patch.dict(repeat, public=first['public'], direct=first['direct'], clients=first['clients']):
            with self.assertRaisesRegex(ValueError, 'reused a trial key'):
                verify(self.record, require_current=False)
