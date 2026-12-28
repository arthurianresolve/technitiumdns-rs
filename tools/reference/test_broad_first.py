"""Controls for dual cold admission, held publication order and actual selection."""

import copy
import json
import unittest

from runtime_test_fixture import verify_routes
from broad_first_case import load_spec, workload
from broad_first_order import validate as validate_order
from verify_broad_first import FOLDER, compare_parents, validate, validate_cache, validate_replies, verify


class BroadFirstTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = {role: json.loads((FOLDER / f'{role}-default.json').read_bytes())
                       for role in ('original', 'stock', 'observer')}
        cls.legacy = json.loads((FOLDER / 'original-legacy.json').read_bytes())
        cls.orders = json.loads((FOLDER / 'publication-order.json').read_bytes())['orders']

    def row(self, role='observer', validating=True):
        return copy.deepcopy(next(r for r in self.records[role]['results'] if r['transport'] == 'udp' and
                                  r['family'] == 4 and r['validating'] is validating and
                                  r['kind'] == 'broad-first-plain' and r['repeat'] == 'a'))

    def spec(self, row):
        return workload(load_spec(), row['family'], row['kind'])

    def order(self, row):
        return copy.deepcopy(next(o['witness'] for o in self.orders if o['witness']['process'] == row['process']))

    def test_complete_matrix_parent_packets_and_all_publication_witnesses(self):
        self.assertEqual(verify(require_current=False), 580)
        self.assertEqual(verify_routes(verify), 580)
        result = compare_parents(self.legacy)
        self.assertEqual(result['compared_client_replies'], 12)
        self.assertEqual(result['compared_peer_exchanges'], 8)
        self.assertEqual(len(self.orders), 580)

    def test_two_arrivals_must_precede_broad_release_and_narrow_completion(self):
        for change in (lambda w: w['held'].pop(),
                       lambda w: w['releases'][1].__setitem__(0, w['releases'][0][0] - 1),
                       lambda w: w['held'][1].__setitem__(0, w['releases'][0][0] + 1),
                       lambda w: w['arrivals'].pop()):
            with self.subTest(change=change), self.assertRaises(ValueError):
                row = self.row()
                witness = self.order(row)
                change(witness)
                validate_order(witness, row, self.spec(row), 'observer')

    def test_a_held_arrival_is_not_a_completed_exchange(self):
        row = self.row()
        self.assertEqual((row['replies'][0]['peer_arrivals'], row['replies'][0]['peer_queries']), (9, 8))
        row['replies'][0]['peer_arrivals'] = 8
        with self.assertRaises(ValueError):
            validate_replies(row, self.spec(row), 'observer')
        with self.assertRaises(ValueError):
            validate_order(self.order(row), row, self.spec(row), 'observer')

    def test_the_signed_narrow_leaf_cannot_alias_the_broad_fixture_value(self):
        # This is the content check that rejected the initial development pilot.
        for role in ('original', 'observer'):
            with self.subTest(role=role), self.assertRaises(ValueError):
                row = self.row(role)
                row['replies'][1]['answers'][0]['address'] = row['replies'][0]['answers'][0]['address']
                validate_replies(row, self.spec(row), role)

    def test_first_publication_keeps_exactly_one_other_flight_pending(self):
        for field, value in [('flight_count', 0), ('entry_count', 2), ('failure_count', 1)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                row = self.row()
                row['snapshots'][0][field] = value
                validate_cache(row, self.spec(row), 'default')

    def test_inside_selection_and_outside_warm_reads_preserve_both_reservations(self):
        row = self.row()
        for entry in row['snapshots'][2]['entries']:
            entry['selected'] = entry['network'].endswith('/16')
        with self.assertRaises(ValueError):
            validate_cache(row, self.spec(row), 'default')
        row = self.row()
        row['snapshots'][2]['entries'][0]['charge'] += 1
        row['snapshots'][2]['bytes'] += 1
        with self.assertRaises(ValueError):
            validate_cache(row, self.spec(row), 'default')

    def test_original_state_is_observed_before_the_held_narrow_reply_is_released(self):
        row = self.row('original')
        witness = self.order(row)
        witness['snapshots'][0][0] = witness['clients'][1][0] + 1
        with self.assertRaises(ValueError):
            validate_order(witness, row, self.spec(row), 'original')

    def test_order_witnesses_cannot_erase_identity_or_replace_zero_with_boolean(self):
        for change in (lambda w: w.update(schema=True),
                       lambda w: w.update(raw_capture_sha256='0' * 64),
                       lambda w: w['held'][0].__setitem__(1, False),
                       lambda w: w['releases'][0].__setitem__(0, False),
                       lambda w: w['clients'][0].__setitem__(2, '0' * 64)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                row = self.row()
                witness = self.order(row)
                change(witness)
                validate_order(witness, row, self.spec(row), 'observer')

    def test_ad_request_and_do_clear_proof_visibility_survive_concurrent_priming(self):
        row = self.row()
        row['replies'][-1]['ad'] = False
        with self.assertRaises(ValueError):
            validate_replies(row, self.spec(row), 'observer')
        row = self.row()
        row['replies'][0]['answers'].append(dict(name='lab.example.com.', type='RRSIG', ttl=120,
                                               covered='A', algorithm=15, independently_valid=True))
        with self.assertRaises(ValueError):
            validate_replies(row, self.spec(row), 'observer')

    def test_frozen_original_packets_route_profiles_and_sources_cannot_be_substituted(self):
        record = copy.deepcopy(self.legacy)
        record['results'][0]['replies'][0]['reply_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            compare_parents(record)
        for change in (lambda r: r['results'].pop(),
                       lambda r: r['source_sha256'].pop(next(iter(r['source_sha256']))),
                       lambda r: r['results'][0].update(namespace=r['results'][0]['outer_namespace'])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                record = copy.deepcopy(self.records['stock'])
                change(record)
                validate(record, 'stock', 'default', require_current=False)


if __name__ == '__main__':
    unittest.main()
