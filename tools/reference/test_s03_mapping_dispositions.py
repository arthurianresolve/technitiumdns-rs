"""Keep zero-counter mappings, physical copies and measurements distinct."""

import copy
import json
from pathlib import Path
import tempfile
import unittest
import zlib
from unittest.mock import patch

from runtime_test_fixture import S03_COHORT_FIXTURE, recorded_runtime
import runtime_source
import s03_mapping_dispositions as evidence
from s03_mapping_payload import (
    FUNCTION, HEADER, MAX_FILENAMES, Reader, UINT32, VERSION,
    decode_mapping, filename_table, filename_tables,
)


def integer(value):
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def table_record(*, compressed=False):
    names = [b'/synthetic-build', b'crates/tdns-transport/src/doh.rs']
    data = b''.join(integer(len(name)) + name for name in names)
    packed = zlib.compress(data) if compressed else data
    payload = integer(len(names)) + integer(len(data)) + integer(len(packed) if compressed else 0) + packed
    return HEADER.pack(0, len(payload), 0, VERSION) + payload


def mapping(table, *, expressions=(), regions=((32, 0, 0, 1, 1, 0, 5),), files=1, file_index=1):
    payload = integer(files) + integer(file_index) + integer(len(expressions))
    payload += b''.join(integer(v) for pair in expressions for v in pair)
    payload += integer(len(regions)) + b''.join(integer(v) for row in regions for v in row)
    return FUNCTION.pack(1, len(payload), 7, int(table['reference'], 16)) + payload


class MappingPayloadControls(unittest.TestCase):
    def setUp(self):
        self.table = filename_table(table_record())

    def decode(self, **kwargs):
        return decode_mapping(mapping(self.table, **kwargs), self.table)

    def test_canonical_integers_and_truncated_overflowing_or_overlong_values(self):
        for value in (0, 1, 127, 128, UINT32):
            reader = Reader(integer(value))
            self.assertEqual(reader.uint(), value)
            reader.done()
        for data in (b'', b'\x80', b'\x80\0', b'\xff'*10, integer(UINT32+1)):
            with self.subTest(data=data), self.assertRaises(ValueError):
                Reader(data).uint()

    def test_compressed_and_uncompressed_filenames_resolve_the_same_source(self):
        for compressed in (True, False):
            table = filename_table(table_record(compressed=compressed))
            self.assertEqual(table['paths'], ['/synthetic-build', '/synthetic-build/crates/tdns-transport/src/doh.rs'])

    def test_wrong_version_size_compression_and_trailing_filenames_are_rejected(self):
        raw = table_record()
        changed = bytearray(raw); changed[12:16] = (5).to_bytes(4, 'little')
        malformed = [bytes(changed), raw[:-1], raw+b'\0', HEADER.pack(0, 3, 0, VERSION)+bytes([1, 1, 1])]
        for record in malformed:
            with self.subTest(record=record), self.assertRaises(ValueError):
                filename_table(record)

    def test_compression_bound_corruption_and_unused_data_reach_their_own_checks(self):
        payload = integer(1)+integer(MAX_FILENAMES+1)+integer(0)
        with self.assertRaisesRegex(ValueError, 'mapping integer'):
            filename_table(HEADER.pack(0, len(payload), 0, VERSION)+payload)
        payload = integer(1)+integer(1)+integer(1)+b'x'
        with self.assertRaisesRegex(ValueError, 'filename compression'):
            filename_table(HEADER.pack(0, len(payload), 0, VERSION)+payload)
        packed = zlib.compress(b'\x01x')+b'x'
        payload = integer(1)+integer(2)+integer(len(packed))+packed
        with self.assertRaisesRegex(ValueError, 'compression size'):
            filename_table(HEADER.pack(0, len(payload), 0, VERSION)+payload)

    def test_duplicate_identical_filename_records_retain_both_physical_offsets(self):
        record = table_record()
        padding = bytes((-len(record)) % 8)
        tables = filename_tables(record+padding+record)
        item, = tables.values()
        self.assertEqual(item['section_offsets'], [0, len(record)+len(padding)])
        if padding:
            with self.assertRaisesRegex(ValueError, 'alignment'):
                filename_tables(record+b'\1'+padding[1:]+record)

    def test_branch_counter_references_and_forward_expressions_are_retained(self):
        row = self.decode(expressions=((1, 5),), regions=((32, 5, 2, 1, 1, 0, 5),))
        self.assertEqual(row['counter_ids'], [0, 1])
        self.assertEqual(row['expressions'], [[1, 5]])
        self.assertEqual(row['regions'], [dict(kind=4, span=[1, 1, 1, 5], true_counter=5, false_counter=2)])

    def test_zero_counter_branches_are_metadata_without_runtime_counts(self):
        row = self.decode()
        self.assertEqual(row['counter_ids'], [])
        self.assertEqual(row['expressions'], [])
        self.assertEqual(row['regions'][0]['true_counter'], 0)
        self.assertEqual(row['regions'][0]['false_counter'], 0)
        self.assertNotIn('observations', row)

    def test_unknown_expansion_mcdc_and_multiple_file_formats_remain_unsupported(self):
        for region in (4, 40, 48, 56):
            with self.subTest(region=region), self.assertRaisesRegex(ValueError, 'unsupported'):
                self.decode(regions=((region, 1, 1, 0, 5),))
        with self.assertRaisesRegex(ValueError, 'multi-file'):
            self.decode(files=2)
        with self.assertRaises(ValueError):
            self.decode(file_index=2)

    def test_invalid_expression_indices_cycles_and_conflicting_operations_fail(self):
        for expressions in (((10, 0),), ((2, 0),), ((2, 3),), ((4, 0),)):
            with self.subTest(expressions=expressions), self.assertRaises(ValueError):
                self.decode(expressions=expressions)

    def test_long_acyclic_expression_graph_does_not_depend_on_python_recursion(self):
        count = 1500
        expressions = tuple((((index+1) << 2) | 2, 0) for index in range(count-1)) + ((1, 0),)
        result = self.decode(expressions=expressions)
        self.assertEqual(len(result['expressions']), count)
        self.assertEqual(result['counter_ids'], [0])

    def test_a_cycle_at_the_end_of_a_long_graph_is_still_rejected(self):
        count = 1500
        expressions = tuple((((index+1) << 2) | 2, 0) for index in range(count-1)) + ((2, 0),)
        with self.assertRaisesRegex(ValueError, 'cyclic mapping expression'):
            self.decode(expressions=expressions)

    def test_gap_whole_line_and_delta_locations_are_preserved(self):
        row = self.decode(regions=((1, 10, 4, 0, (1 << 31)+9), (0, 2, 0, 0, 0)))
        self.assertEqual(row['regions'][0]['kind'], 3)
        self.assertEqual(row['regions'][0]['span'], [10, 4, 10, 9])
        self.assertEqual(row['regions'][1]['span'], [12, 1, 12, UINT32])
        with self.assertRaisesRegex(ValueError, 'non-code'):
            self.decode(regions=((32, 0, 0, 1, 1, 0, (1 << 31)+9),))

    def test_overflow_reversed_spans_trailing_data_and_header_drift_fail(self):
        for regions in (((0, UINT32, 1, 1, 1),), ((0, 1, 9, 0, 4),)):
            with self.subTest(regions=regions), self.assertRaises(ValueError):
                self.decode(regions=regions)
        raw = mapping(self.table)
        with self.assertRaises(ValueError):
            decode_mapping(raw+b'\0', self.table)
        with self.assertRaises(ValueError):
            decode_mapping(raw, dict(self.table, reference='0x0000000000000000'))


class MappingDispositionControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(recorded_runtime(S03_COHORT_FIXTURE, 's03_mapping_dispositions'))
        cls.report = json.loads(evidence.REPORT.read_bytes())

    def test_all_six_names_reconcile_without_physical_copy_or_coverage_transfer(self):
        self.assertEqual(evidence.validate(self.report), dict(duplicate_mapping_names=6,
            explained_zero_counter_placeholders=6, exported_branches=15,
            unique_physical_symbols=2, duplicate_physical_symbols=4, counterless_functions_retained=127))
        self.assertEqual(evidence.controls(self.report), 13)

    def test_explicit_inventory_and_report_paths_match_selected_defaults(self):
        expected = evidence.verify()
        inventory = evidence.INVENTORY
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / 'mapping-dispositions.json'
            report.write_text(json.dumps(self.report))
            missing = Path(temporary) / 'missing.json'
            with patch.object(evidence, 'REPORT', missing):
                self.assertEqual(evidence.verify(inventory, report), expected)
            with patch.object(evidence, 'INVENTORY', missing), patch.object(evidence, 'REPORT', report):
                self.assertEqual(evidence.verify(inventory, report), expected)

    def test_connection_budget_quiescence_has_no_observation_credit(self):
        row, = [row for name, row in self.report['functions'].items()
                if name.endswith('ConnectionBudgetSnapshot9quiescent')]
        self.assertEqual([block['physical_record'] for block in row['physical_counter_records']],
                         [15107, 18284])
        self.assertIn('per-copy evaluation attribution remains open', row['physical_attribution'])
        self.assertEqual(self.report['accepted_pair_credit'], 0)

    def test_zero_cfg_mappings_and_each_duplicate_physical_record_remain_visible(self):
        for name, row in self.report['functions'].items():
            with self.subTest(name=name):
                self.assertEqual(row['placeholder_mapping']['cfg'], '0x0000000000000000')
                self.assertTrue(row['physical_counter_records'])
                if len(row['physical_counter_records']) > 1:
                    self.assertIn('remains open', row['physical_attribution'])

    def test_changed_current_source_is_rejected(self):
        actual = runtime_source.runtime_objects

        def changed(root, commit):
            value = actual(root, commit)
            return {**value, 'crates': '0'*40} if commit == 'HEAD' else value

        with patch.object(runtime_source, 'runtime_objects', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
                evidence.validate(self.report)

    def test_derived_branch_counters_cannot_be_substituted(self):
        altered = copy.deepcopy(self.report)
        name = next(iter(altered['functions']))
        branch = next(r for r in altered['functions'][name]['live_mapping']['regions'] if r['kind'] == 4)
        branch['true_counter'] = 0
        with self.assertRaisesRegex(ValueError, 'physical attribution differs'):
            evidence.validate(altered)


if __name__ == '__main__':
    unittest.main()
