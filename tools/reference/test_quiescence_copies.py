"""Reject attribution changes that could transfer coverage between copies."""

import copy
import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from runtime_test_fixture import S03_COHORT_FIXTURE, recorded_runtime
from quiescence_copies import ROOT, archive_profile, sha
from verify_quiescence_copies import (
    NATIVE_RESOURCE_VERSIONS,
    QUIESCENCE_SETTLE_SAMPLES,
    REPORT,
    raw_profile_digest,
    validate,
    verify,
)


class QuiescenceCopiesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(recorded_runtime(S03_COHORT_FIXTURE, 'verify_quiescence_copies'))
        cls.report = json.loads(REPORT.read_bytes())

    def test_raw_profiles_are_archived_losslessly_and_compactly(self):
        data = bytes(range(256)) * 4096
        with tempfile.TemporaryDirectory() as temporary:
            raw = Path(temporary) / 'run.profraw'
            raw.write_bytes(data)
            raw_digest, archive_digest = archive_profile(raw)
            archive = Path(str(raw) + '.gz')
            self.assertFalse(raw.exists())
            self.assertEqual(gzip.decompress(archive.read_bytes()), data)
            self.assertEqual(raw_digest, hashlib.sha256(data).hexdigest())
            self.assertEqual(archive_digest, hashlib.sha256(archive.read_bytes()).hexdigest())
            self.assertLess(archive.stat().st_size, len(data))

    def test_raw_profile_identity_supports_both_archive_schemas(self):
        digest = 'a' * 64
        self.assertEqual(raw_profile_digest({'raw_sha256': {'run.profraw': digest}}), digest)
        self.assertEqual(raw_profile_digest({
            'raw_sha256': {'run.profraw.gz': 'b' * 64}, 'raw_profile_sha256': digest,
        }), digest)

    def reject(self, mutate):
        """Apply one evidence corruption without changing the pinned original."""
        report = copy.deepcopy(self.report)
        mutate(report)
        with self.assertRaises((ValueError, KeyError)):
            validate(report, require_current=False)

    def test_pinned_archive(self):
        # This archive is intentionally historical. The CLI gate separately
        # rejects it when the current runtime no longer matches its source.
        result = verify(require_current=False)
        self.assertEqual(result['processes'], 48)
        self.assertEqual(result['accepted_pairs'], 0)
        self.assertFalse(result['complete_predicate_coverage'])

    def test_capture_recovers_records_from_unlabelled_trials(self):
        report = copy.deepcopy(self.report)
        expected = report.pop("physical_records")
        self.assertEqual(validate(report, require_current=False)["reconciled_copies"], expected)

    def test_substituted_block(self):
        self.reject(lambda r: r['rows'][1]['copies'][0].update(physical_record=0))

    def test_missing_process(self):
        self.reject(lambda r: r['rows'].pop())

    def test_borrowed_process(self):
        self.reject(lambda r: r['rows'][1].update(process=r['rows'][0]['process']))

    def test_ordinary_counter_claim(self):
        self.reject(lambda r: r['rows'][0].update(copies=r['rows'][1]['copies']))

    def test_wrong_image(self):
        self.reject(lambda r: r['binary_sha256'].update(instrumented='0' * 64))

    def test_wrong_source(self):
        self.reject(lambda r: r['sources'].update({'tools/reference/quiescence_copies.py': '0' * 64}))
    def test_s01_test_only_source_retains_two_settle_passes(self):
        source_hash = sha(ROOT / 'crates/tdnsd/src/main.rs')
        self.assertEqual(QUIESCENCE_SETTLE_SAMPLES[source_hash], 2)

    def test_missing_mode_measurement(self):
        def mutate(r):
            row = next(x for x in r['rows'] if x['mode'] == 'native' and x['reporting'])
            row['observations']['frames'][0]['native'] = None
        self.reject(mutate)

    def test_native_version_must_match_the_measured_binary(self):
        def mutate(report):
            row = next(r for r in report['rows'] if r['mode'] == 'native' and r['reporting'])
            frame = row['observations']['frames'][0]['native']
            frame['version'] = 4 if frame['version'] == 6 else 6
        self.reject(mutate)

    def test_shared_record_cannot_claim_separate_copies(self):
        self.reject(lambda r: r['physical_records'].update(native=1))

    def test_dd8d_build_uses_native_schema_six(self):
        self.assertEqual(
            NATIVE_RESOURCE_VERSIONS['50a3a033dfa1f7d9c1ba36cfe74878b4a7a93d28693eaecd35b0fb0e1e2293b5'],
            6,
        )

    def test_b882_build_uses_native_schema_six(self):
        self.assertEqual(
            NATIVE_RESOURCE_VERSIONS['be94763140c7c795cdc37310c979f7259e3c6091c7faed5e02941d41dcf52d14'],
            6,
        )

    def test_duplicated_physical_record(self):
        self.reject(lambda r: r['rows'][1]['copies'].extend(r['rows'][1]['copies'][:]))

    def test_missing_active_counts(self):
        for mode in ('native', 'explicit'):
            with self.subTest(mode=mode):
                report = copy.deepcopy(self.report)
                row = next(r for r in report['rows'] if r['mode'] == mode and
                           r['reporting'] and r['role'] == 'instrumented')
                active, = (block for block in row['copies'] if any(block['counters']))
                self.assertEqual(active['physical_record'], report['physical_records'][mode])
                active.update(counters=[0] * 6, branches=[[0, 0]] * 5)
                with self.assertRaisesRegex(ValueError, 'physical quiescence counters'):
                    validate(report, require_current=False)

    def test_unmeasured_zero(self):
        self.reject(lambda r: r['rows'][0].update(peer_queries=None))

    def test_archived_image_cannot_borrow_schema_six(self):
        cohort = REPORT.parent.parent / 'current-refresh-0679be00'
        report = json.loads((cohort / 'quiescence-copies.json').read_bytes())
        for row in report['rows']:
            for frame in row['observations']['frames']:
                if frame['native'] is not None:
                    frame['native']['version'] = 6
        with self.assertRaisesRegex(ValueError, 'idle quiescence schema version differs from its source'):
            validate(report, cohort=cohort, require_current=False)

    def test_schema_six_image_cannot_borrow_an_older_native_report(self):
        for version in (4, 5, True):
            report = copy.deepcopy(self.report)
            for row in report['rows']:
                for frame in row['observations']['frames']:
                    if frame['native'] is not None:
                        frame['native']['version'] = version
            with self.subTest(version=version):
                with self.assertRaisesRegex(ValueError, 'idle quiescence schema version differs from its source'):
                    validate(report, require_current=False)


if __name__ == '__main__':
    unittest.main()
