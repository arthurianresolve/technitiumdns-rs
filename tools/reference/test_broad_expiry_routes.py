"""Controls for broad expiry, live narrow selection and scope/byte reclamation."""

import copy
import json
import unittest

from runtime_test_fixture import verify_routes
from broad_expiry_routes_case import load_spec, workload
from verify_broad_expiry_routes import (FOLDER, compare_parent, networks, validate, validate_cache,
                                        validate_original_cache, validate_queries, validate_replies, verify)


class BroadExpiryRoutesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = {role: json.loads((FOLDER / f'{role}-default.json').read_bytes())
                       for role in ('original', 'stock', 'observer')}
        cls.legacy = json.loads((FOLDER / 'original-legacy.json').read_bytes())

    def row(self, role='observer'):
        return copy.deepcopy(next(r for r in self.records[role]['results'] if r['transport'] == 'udp' and
                                  r['family'] == 4 and r['validating'] and r['repeat'] == 'a'))

    def spec(self, row):
        return workload(load_spec(), row['family'], row['kind'])

    def test_complete_source_bound_matrix_and_exact_common_original_packets(self):
        self.assertEqual(verify(require_current=False), 290)
        self.assertEqual(verify_routes(verify), 290)
        self.assertEqual(compare_parent(self.legacy)['compared_replies'], 6)

    def test_parent_bytes_and_expired_metadata_are_independent_controls(self):
        record = copy.deepcopy(self.legacy)
        for row in record['results']:
            row['retained'][2].reverse()
        self.assertEqual(compare_parent(record)['compared_replies'], 6)
        for change in (lambda r: r['results'][0]['replies'][2].update(reply_sha256='0' * 64),
                       lambda r: next(e for e in r['results'][0]['retained'][2] if e['expired']).update(expired=False),
                       lambda r: next(e for e in r['results'][0]['retained'][2] if not e['expired']).update(ttl=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                changed = copy.deepcopy(record)
                change(changed)
                compare_parent(changed)

    def test_expiry_lookup_requires_the_measured_wait(self):
        for value in (None, 0, 1499, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                row = self.row()
                row['replies'][2]['expiry_wait_ms'] = value
                validate_replies(row, self.spec(row), 'observer')
        row = self.row()
        row['replies'][2].pop('expiry_wait_ms')
        with self.assertRaises(ValueError):
            validate_replies(row, self.spec(row), 'observer')

    def test_original_global_and_native_live_narrow_outcomes_are_not_collapsed(self):
        for role in ('original', 'stock'):
            for change in (lambda r: r['replies'][2]['answers'][0].update(address='192.0.2.16'),
                           lambda r: r['replies'][2]['ecs'].update(scope=16),
                           lambda r: r['replies'][3].update(ad=1),
                           lambda r: r['replies'][2]['answers'][0].update(ttl=0)):
                with self.subTest(role=role, change=change), self.assertRaises(ValueError):
                    row = self.row(role)
                    change(row)
                    validate_replies(row, self.spec(row), role)

    def test_native_expired_scope_and_charge_are_reclaimed_together(self):
        row = self.row()
        broad = networks(self.spec(row))[1]
        expired = copy.deepcopy(next(e for e in row['snapshots'][1]['entries'] if e['network'] == broad))
        expired.update(fresh=False, eligible=False, selected=False)
        for snapshot in row['snapshots'][2:]:
            snapshot['entries'].append(copy.deepcopy(expired))
            snapshot['entry_count'] += 1
            snapshot['scope_count'] += 1
            snapshot['bytes'] += expired['charge']
        with self.assertRaises(ValueError):
            validate_cache(row, self.spec(row), 'default')
        for change in (lambda r: r['snapshots'][2]['entries'][0].update(selected=False),
                       lambda r: r['snapshots'][2].update(scope_count=2),
                       lambda r: r['snapshots'][3].update(bytes=r['snapshots'][1]['bytes'])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                row = self.row()
                change(row)
                validate_cache(row, self.spec(row), 'default')

    def test_original_expired_ttl_30_is_not_a_live_or_served_answer(self):
        for field, value in (('expired', False), ('stale', False), ('ttl', 1), ('original_ttl', 30)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                row = self.row('original')
                record = next(e for e in row['retained'][2] if e['expired'])
                record[field] = value
                validate_original_cache(row, self.spec(row))

    def test_chain_work_and_warm_peer_silence_are_measured_separately(self):
        for role in ('original', 'stock'):
            row = self.row(role)
            row['replies'][3]['peer_queries'] += 1
            with self.assertRaises(ValueError):
                validate_replies(row, self.spec(row), role)
            row = self.row(role)
            key = next(q for q in row['queries'] if q['type'] == 'DNSKEY')
            key['ecs'] = copy.deepcopy(row['queries'][0]['ecs'])
            with self.assertRaises(ValueError):
                validate_queries(row, self.spec(row), role)

    def test_profile_source_namespace_and_live_route_controls_are_bound(self):
        for change in (lambda r: r['results'].pop(),
                       lambda r: r['source_sha256'].pop(next(iter(r['source_sha256']))),
                       lambda r: r['results'][0].update(namespace=r['results'][0]['outer_namespace']),
                       lambda r: r['results'][0]['authority'].update(peer_queries=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                record = copy.deepcopy(self.records['stock'])
                change(record)
                validate(record, 'stock', 'default', require_current=False)


if __name__ == '__main__':
    unittest.main()
