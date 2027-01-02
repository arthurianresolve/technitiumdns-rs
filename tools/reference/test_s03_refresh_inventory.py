"""Keep full-file LLVM aliases, counter absence and layout faults distinct."""
import copy
import gzip
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

from verify_s03_refresh_inventory import validate as validate_inventory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'decision-coverage'))
from s03_refresh_inventory import FUNCTION, PARSER_ARTIFACT, PROFILE, linked_inventory, retain_parser_identity


def sections(mappings, records, counters):
    functions = bytearray()
    for name, cfg in mappings:
        functions.extend(FUNCTION.pack(name, 1, cfg, 0)+b'x')
        functions.extend(bytes((-len(functions))%8))
    packed = bytearray()
    for index, (name, cfg, first, count) in enumerate(records):
        packed.extend(PROFILE.pack(name, cfg, 2000+first*8-1000-index*PROFILE.size, count))
    return [(0, bytes(functions)), (1000, bytes(packed)), (2000, bytes(counters*8))]


def ref(name):
    return name.to_bytes(8, 'little').hex()


class FreshLinkedInventoryControls(unittest.TestCase):
    def test_parser_executable_identity_is_retained_and_immutable(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            build_path = work/'build.json'
            build_path.write_text(json.dumps({'retained_sha256': {'target/release/tdnsd': 'a'*64}}))
            parser = work/PARSER_ARTIFACT
            parser.parent.mkdir(parents=True)
            parser.write_bytes(b'qualified source parser')
            parser.chmod(0o755)

            retain_parser_identity(work)
            recorded = json.loads(build_path.read_bytes())['retained_sha256'][PARSER_ARTIFACT]
            self.assertEqual(recorded, hashlib.sha256(parser.read_bytes()).hexdigest())
            retain_parser_identity(work)

            parser.write_bytes(b'different source parser')
            with self.assertRaisesRegex(ValueError, 'changed after its identity was recorded'):
                retain_parser_identity(work)

    def test_archived_inventory_uses_its_pinned_tool_sources(self):
        root = Path(__file__).resolve().parents[2]
        path = root/'evidence/s03/current-refresh-0af69deb/inventory.json.gz'
        report = json.loads(gzip.decompress(path.read_bytes()))
        summary = validate_inventory(report, require_current=False)
        self.assertEqual(summary['source_facts'], 31090)
        self.assertEqual(report['build']['source_commit'], '0af69debcbb78ac4adff14f9b963bcb38573bd2d')

    def test_archived_parser_digest_cannot_conflict_with_retained_build(self):
        root = Path(__file__).resolve().parents[2]
        path = root/'evidence/s03/current-refresh-0af69deb/inventory.json.gz'
        report = json.loads(gzip.decompress(path.read_bytes()))
        report = copy.deepcopy(report)
        report['build']['retained_sha256']['parser-target/debug/tdns-source-inventory'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'parser executable is not bound'):
            validate_inventory(report, require_current=False)

    def test_single_mapping_and_actual_block(self):
        result = linked_inventory({ref(11): 'owner'}, sections([(11, 3)], [(11, 3, 0, 2)], 2))
        self.assertEqual((result['profile_records'], result['counters']), (1, 2))
        row = result['symbols'][ref(11)]
        self.assertEqual(len(row['mappings']), 1)
        self.assertEqual(row['counter_records'], [dict(cfg='0x0000000000000003', first_counter=0,
                                                      count=2, physical_record=0)])

    def test_two_cfg_mappings_are_retained_without_assignment_or_merging(self):
        value = sections([(11, 3), (11, 4)], [(11, 3, 0, 1), (11, 4, 1, 2)], 3)
        row = linked_inventory({ref(11): 'owner'}, value)['symbols'][ref(11)]
        self.assertEqual([m['cfg'] for m in row['mappings']], ['0x0000000000000003', '0x0000000000000004'])
        self.assertEqual(len(row['counter_records']), 2)
        self.assertIn('ambiguous', row['attribution'])

    def test_duplicate_mapping_payload_is_still_a_separate_record(self):
        row = linked_inventory({ref(11): 'owner'}, sections([(11, 3), (11, 3)], [(11, 3, 0, 1)], 1))['symbols'][ref(11)]
        self.assertEqual(len(row['mappings']), 2)
        self.assertNotEqual(row['mappings'][0]['section_offset'], row['mappings'][1]['section_offset'])
        self.assertEqual(row['mappings'][0]['mapping_sha256'], row['mappings'][1]['mapping_sha256'])
        self.assertIn('ambiguous', row['attribution'])

    def test_counterless_mapping_does_not_borrow_another_functions_block(self):
        row = linked_inventory({ref(11): 'owner'}, sections([(11, 3)], [(12, 3, 0, 1)], 1))['symbols'][ref(11)]
        self.assertEqual(row['counter_records'], [])
        self.assertEqual(len(row['mappings']), 1)

    def test_selected_counter_requires_its_own_cfg_mapping(self):
        with self.assertRaisesRegex(ValueError, 'counter CFG'):
            linked_inventory({ref(11): 'owner'}, sections([(11, 3)], [(11, 4, 0, 1)], 1))

    def test_selected_symbol_requires_a_coverage_mapping(self):
        with self.assertRaisesRegex(ValueError, 'missing LLVM'):
            linked_inventory({ref(11): 'owner'}, sections([(12, 3)], [(12, 3, 0, 1)], 1))

    def test_all_counter_blocks_including_unselected_symbols_are_checked(self):
        for records, size, message in [([(11, 3, 0, 1), (12, 3, 0, 1)], 2, 'gap or overlap'),
                                        ([(11, 3, 1, 1)], 2, 'gap or overlap'),
                                        ([(11, 3, 0, 1)], 2, 'incomplete'),
                                        ([(11, 3, -1, 1)], 1, 'invalid linked'),
                                        ([(11, 3, 0, 0)], 1, 'invalid linked')]:
            with self.subTest(records=records), self.assertRaisesRegex(ValueError, message):
                linked_inventory({ref(11): 'owner'}, sections([(11, 3)], records, size))

    def test_truncated_coverage_header_or_body_is_rejected(self):
        for raw in (b'x', FUNCTION.pack(11, 100, 3, 0)+b'x'):
            data = sections([(11, 3)], [(11, 3, 0, 1)], 1)
            data[0] = (0, raw)
            with self.subTest(length=len(raw)), self.assertRaisesRegex(ValueError, 'truncated LLVM'):
                linked_inventory({ref(11): 'owner'}, data)

    def test_profile_stride_change_is_rejected(self):
        data = sections([(11, 3)], [(11, 3, 0, 1)], 1)
        data[1] = (1000, data[1][1]+b'x')
        with self.assertRaisesRegex(ValueError, 'stride'):
            linked_inventory({ref(11): 'owner'}, data)
