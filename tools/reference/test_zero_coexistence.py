"""Reject altered coexistence, lifetime, partition and provenance observations."""

import copy
import json
import unittest

from runtime_test_fixture import verify_routes
from verify_zero_coexistence import FOLDER, load_spec, validate, validate_cache, validate_replies, verify


class ZeroCoexistenceEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock = json.loads((FOLDER / 'stock.json').read_bytes())
        cls.observer = json.loads((FOLDER / 'observer.json').read_bytes())
        cls.spec = load_spec()

    def test_complete_paired_matrix(self):
        self.assertEqual(verify(require_current=False), 128)
        self.assertEqual(verify_routes(verify), 128)

    def test_profile_and_control_coverage(self):
        def missing_repeat(record):
            record['results'].pop()

        def duplicate_process(record):
            record['results'][1]['process'] = record['results'][0]['process']

        def missing_authority(record):
            record['results'][0]['authority']['peer_queries'] = 1

        def reused_namespace(record):
            record['results'][0]['namespace'] = record['results'][0]['outer_namespace']

        def wrong_build(record):
            record['daemon_sha256'] = '0' * 64

        for mutate in (missing_repeat, duplicate_process, missing_authority, reused_namespace, wrong_build):
            with self.subTest(control=mutate.__name__):
                record = copy.deepcopy(self.stock)
                mutate(record)
                with self.assertRaises(ValueError):
                    validate(record, 'stock', require_current=False)

    def test_client_and_peer_controls(self):
        baseline = next(row for row in self.stock['results'] if row['validating'])

        def wrong_answer(row):
            row['replies'][4]['address'] = self.spec['answers']['global']

        def wrong_zero_echo(row):
            row['replies'][5]['ecs']['source'] = 32

        def lost_validation(row):
            row['replies'][3]['ad'] = False

        def unverified_signature(row):
            row['replies'][3]['independently_verified_signature'] = False

        def invented_warm_query(row):
            row['replies'][3]['peer_queries'] += 1

        def zero_cap_disclosure(row):
            query = next(q for q in row['queries'] if q['ecs'] is not None)
            query['ecs_wire'] = query['ecs_wire'][:-2] + '18'

        def missing_trust_query(row):
            row['queries'].pop(0)

        for mutate in (wrong_answer, wrong_zero_echo, lost_validation, unverified_signature,
                       invented_warm_query, zero_cap_disclosure, missing_trust_query):
            with self.subTest(control=mutate.__name__):
                row = copy.deepcopy(baseline)
                mutate(row)
                with self.assertRaises(ValueError):
                    validate_replies(row, self.spec)

    def test_cache_controls(self):
        baseline = next(row for row in self.observer['results'] if row['expires'] == 'global')

        def missing_observations(row):
            row['snapshots'] = []

        def wrong_partition(row):
            selected = next(e for e in row['snapshots'][4]['entries'] if e['selected'])
            selected['network'] = '198.51.100.0/24'

        def expired_still_eligible(row):
            entry = next(e for e in row['snapshots'][6]['entries'] if not e['fresh'])
            entry['eligible'] = True

        def byte_accounting(row):
            row['snapshots'][2]['bytes'] += 1

        def scope_accounting(row):
            row['snapshots'][2]['scope_count'] += 1

        def unremoved_flight(row):
            row['snapshots'][7]['flight_count'] = 1

        for mutate in (missing_observations, wrong_partition, expired_still_eligible,
                       byte_accounting, scope_accounting, unremoved_flight):
            with self.subTest(control=mutate.__name__):
                row = copy.deepcopy(baseline)
                mutate(row)
                with self.assertRaises(ValueError):
                    validate_cache(row, self.spec)


if __name__ == '__main__':
    unittest.main()
