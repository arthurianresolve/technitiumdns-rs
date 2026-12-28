"""Controls for unsupported-algorithm evidence and independently checked positive fixtures."""

import copy
import json
import unittest

from runtime_test_fixture import verify_routes
from verify_pinned_pq_positive import (FOLDER, compare_classical_parent, validate, validate_cache,
                                       validate_replies, validate_row, verify)


class PinnedPositiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = json.loads((FOLDER / 'original.json').read_bytes())
        cls.stock = json.loads((FOLDER / 'stock.json').read_bytes())
        cls.observer = json.loads((FOLDER / 'observer.json').read_bytes())

    def row(self, record, scenario):
        return copy.deepcopy(next(row for row in record['results'] if row['scenario'] == scenario and row['repeat'] == 'a'))

    def test_complete_source_bound_positive_matrix_and_common_original_inputs(self):
        self.assertEqual(verify(require_current=False), 36)
        self.assertEqual(verify_routes(verify), 36)
        self.assertEqual(compare_classical_parent(self.original), 6)

    def test_unsupported_is_observed_diagnostic_and_insecure_state(self):
        for scenario in ('dnssec_algorithm_18', 'dnssec_algorithm_19', 'dnssec_dual_pq_only_valid'):
            for mutate in (lambda row: row['replies'][0]['ede'].pop(),
                           lambda row: row['replies'][1].update(ad=True)):
                with self.subTest(scenario=scenario), self.assertRaises(ValueError):
                    row = self.row(self.original, scenario)
                    mutate(row)
                    validate_replies(row, 'original')

    def test_mixed_cold_and_warm_ad_observations_are_not_collapsed(self):
        for phase in (0, 1, 2):
            with self.subTest(phase=phase), self.assertRaises(ValueError):
                row = self.row(self.original, 'dnssec_dual_valid')
                row['replies'][phase]['ad'] = not row['replies'][phase]['ad']
                validate_replies(row, 'original')

    def test_measured_unsupported_key_omission_is_distinct_from_equal_total_work(self):
        record = copy.deepcopy(self.original)
        row = next(row for row in record['results'] if row['scenario'] == 'dnssec_algorithm_18')
        root = next(query for query in row['queries'] if query['name'] == '.')
        root['name'] = 'lab.example.com.'
        with self.assertRaises(ValueError):
            validate(record, 'original', require_current=False)

    def test_every_fixture_algorithm_requires_independent_verification(self):
        for scenario, algorithm in (('dnssec_algorithm_14', 14), ('dnssec_algorithm_18', 18), ('dnssec_algorithm_19', 19)):
            with self.subTest(scenario=scenario), self.assertRaises(ValueError):
                record = copy.deepcopy(self.original)
                row = next(row for row in record['results'] if row['scenario'] == scenario)
                row['fixture_verified']['algorithms'].remove(algorithm)
                validate(record, 'original', require_current=False)

    def test_checked_cd_reuse_keeps_actual_secure_entry_and_warm_silence(self):
        changes = (
            lambda row: row['snapshots'][2].update(event='warm'),
            lambda row: row['snapshots'][2].update(unchecked=False),
            lambda row: row['snapshots'][2]['entries'][0].update(unchecked=True),
            lambda row: row['snapshots'][2]['entries'][0].update(selected=False),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                row = self.row(self.observer, 'dnssec_algorithm_19')
                mutate(row)
                validate_cache(row)
        row = self.row(self.stock, 'dnssec_algorithm_18')
        row['replies'][2]['peer_queries'] += 1
        with self.assertRaises(ValueError):
            validate_replies(row, 'stock')

    def test_common_original_control_does_not_accept_changed_fields(self):
        record = copy.deepcopy(self.original)
        record['results'][0]['replies'][0]['ad'] = False
        with self.assertRaises(ValueError):
            compare_classical_parent(record)

    def test_source_build_process_namespace_and_loaded_assemblies_are_bound(self):
        changes = (
            lambda record: record['results'].pop(),
            lambda record: record['source_sha256'].pop(next(iter(record['source_sha256']))),
            lambda record: record['peer_build'].update(features=[]),
            lambda record: record['results'][0].update(namespace=record['results'][0]['outer_namespace']),
            lambda record: record['results'][1].update(peer_process=record['results'][0]['peer_process']),
            lambda record: record['results'][0]['original_identity']['assemblies'][0].update(sha256='0' * 64),
        )
        for index, mutate in enumerate(changes):
            with self.subTest(control=index), self.assertRaises(ValueError):
                record = copy.deepcopy(self.original)
                mutate(record)
                validate(record, 'original', require_current=False)


if __name__ == '__main__':
    unittest.main()
