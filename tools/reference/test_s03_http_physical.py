"""Rejection controls for DoH physical records and skipped evaluations."""

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from runtime_test_fixture import S03_COHORT_FIXTURE, recorded_runtime
import runtime_source

import s03_physical_profile as physical
import verify_s03_http_physical as verifier


class PhysicalCounterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(recorded_runtime(
            S03_COHORT_FIXTURE, 's03_mapping_dispositions', 's03_listener_socket',
            's03_http_physical', 'verify_s03_http_physical'))
        cls.report = json.loads(verifier.REPORT.read_bytes())
        cls.metadata, disposition, _ = verifier.capture.bindings()
        cls.mapping = disposition['functions'][cls.report['symbol']]['live_mapping']

    def test_submitted_report_and_mutations(self):
        self.assertEqual(verifier.verify(), 3)
        self.assertEqual(verifier.verify(require_current=False), 3)

    def test_explicit_staged_report_uses_candidate_validation(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'http-physical.json'
            path.write_text(json.dumps(self.report))
            self.assertEqual(verifier.verify(report_path=path), 3)

    def test_dd8d_build_has_its_own_physical_record_layout(self):
        binary_sha = '50a3a033dfa1f7d9c1ba36cfe74878b4a7a93d28693eaecd35b0fb0e1e2293b5'
        self.assertEqual(verifier.capture.record_ids(binary_sha), (5319, 11463))
        self.assertEqual(physical.LAYOUTS[binary_sha], physical.Layout(
            records=52731,
            counters=105554,
            names=1248392,
            counter_delta=844432,
            address_delta=20586432,
            build_id=bytes.fromhex('ea61bfdc2f378282f9797c2074082ed3f9699dae'),
            data_sha='c18cefecfa7d0ee4df7313f847dc8ca5111972c80de8e8157501067e812c091d',
            names_sha='4fb6b713fa1696ea421da2396ba730a2fc53ac0c849a5fe25c5da52bed46b1e0',
        ))

    def test_b882_build_has_its_own_physical_record_layout(self):
        binary_sha = 'be94763140c7c795cdc37310c979f7259e3c6091c7faed5e02941d41dcf52d14'
        self.assertEqual(verifier.capture.record_ids(binary_sha), (5319, 13199))
        self.assertEqual(physical.LAYOUTS[binary_sha], physical.Layout(
            records=52719,
            counters=105571,
            names=1245154,
            counter_delta=844568,
            address_delta=20587904,
            build_id=bytes.fromhex('0b865760673e7dd0e3353d01e0afe4edadc3517a'),
            data_sha='8dfeddd14978c2ab17a464f7740a9051b0a2d95f008eb31cac86ce4683a61981',
            names_sha='82ddee4e624c1ad07297b2f089499beffe9a028c4f3d0a039238c92830935b21',
        ))

    def test_ce030_build_has_its_own_physical_record_layout(self):
        binary_sha = 'c0a110755a70e44f66a94126a1623b768c3eb0e03e31dcf3c3dacd2f200222ac'
        self.assertEqual(verifier.capture.record_ids(binary_sha), (5319, 14518))
        self.assertEqual(physical.LAYOUTS[binary_sha], physical.Layout(
            records=52717,
            counters=105569,
            names=1244744,
            counter_delta=844552,
            address_delta=20592208,
            build_id=bytes.fromhex('3baf46548edde900ee545706704f9fe049e1add5'),
            data_sha='9f2e8bf064bd3693579f23e9a7828c3b7ddedf4747b7dfed4b731549c78d8f5e',
            names_sha='70c508b7c1d064098d97a86b842a7c4528855316bb4710d1b5228856e3649dd2',
        ))

    def test_unknown_executable_cannot_reuse_a_counter_layout(self):
        metadata = copy.deepcopy(self.metadata)
        metadata['binary_sha256']['instrumented'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'unregistered HTTP counter layout'):
            verifier.record_ids(metadata)

    def test_default_rejects_another_runtime(self):
        actual = runtime_source.runtime_objects

        def changed(root, commit):
            original = actual(root, commit)
            return {**original, 'crates': '0'*40} if commit == 'HEAD' else original

        with patch.object(runtime_source, 'runtime_objects', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current'):
                verifier.verify()
        with self.assertRaisesRegex(ValueError, 'qualification mode'):
            verifier.verify(require_current=None)

    def test_both_413_paths_have_different_counter_records(self):
        for proto in ('h2', 'h3'):
            rows = {r['case']: r for r in self.report['observations']
                    if r['repeat'] == 0 and r['role'] == 'instrumented'}
            streamed = rows[f'{proto}/post-limit']
            declared = rows[f'{proto}/declared-limit']
            self.assertEqual(streamed['outcome'], declared['outcome'])
            self.assertEqual(streamed['outcome']['status'], 413)
            self.assertEqual([b['counters'] for b in streamed['blocks']], [[0, 0, 0], [0, 0, 0]])
            self.assertEqual([b['counters'] for b in declared['blocks']], [[0, 0, 0], [1, 0, 1]])

    def test_counter_equations_preserve_skips(self):
        for counts, expected in [([0, 0, 0], [[0, 0], [0, 0]]),
                                 ([1, 1, 0], [[1, 0], [0, 0]]),
                                 ([1, 0, 0], [[0, 1], [0, 1]]),
                                 ([1, 0, 1], [[0, 1], [1, 0]])]:
            self.assertEqual(physical.branches(self.mapping, counts), expected)
        for counts in ([1, 1, 1], [0, 1, 0], [1, 0], [1, 0, 0, 0]):
            with self.assertRaises(ValueError):
                physical.branches(self.mapping, counts)

    def test_invalid_or_cyclic_counter_reference(self):
        for encoded in (2, 12, 17, 1002):
            mapping = copy.deepcopy(self.mapping)
            mapping['expressions'] = [[encoded, 0]]
            mapping['regions'] = [dict(kind=4, true_counter=2, false_counter=0)]
            with self.assertRaises(ValueError):
                physical.branches(mapping, [1, 0, 0])

    def test_unsupported_raw_header(self):
        for raw in (b'', bytes(physical.HEADER.size), bytes(physical.HEADER.size+32)):
            with self.assertRaises(ValueError):
                physical.sections(raw, self.report['binary_sha256']['instrumented'])

    def test_archived_counter_locations_cannot_qualify_the_current_image(self):
        archived = json.loads(verifier.ARCHIVE.read_bytes())
        altered = copy.deepcopy(self.report)
        for old, new in zip(archived['observations'], altered['observations'], strict=True):
            if new['role'] == 'instrumented':
                new['blocks'] = old['blocks']
        with self.assertRaisesRegex(ValueError, 'attribution'):
            verifier.validate(altered, self.metadata)
        with self.assertRaisesRegex(ValueError, 'wrong physical profile executable'):
            physical.sections(b'', '0'*64)

    def test_merged_counts_cannot_replace_individual_blocks(self):
        altered = copy.deepcopy(self.report)
        row = next(r for r in altered['observations'] if r['case'] == 'h2/get-maximum' and r['role'] == 'instrumented')
        row['blocks'][0].update(counters=[1, 0, 0], branches=[[0, 1], [0, 1]])
        with self.assertRaisesRegex(ValueError, 'attribution'):
            verifier.validate(altered, self.metadata)
