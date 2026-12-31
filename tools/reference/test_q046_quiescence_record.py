"""Reject corrupted or overstated retained Q046 compiled-map metadata."""

import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/reference"))

import verify_q046_quiescence_record as record_check


class Q046QuiescenceRecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads(record_check.RECORD.read_bytes())

    def test_committed_record_and_rejection_controls(self):
        summary = record_check.verify()

        self.assertEqual(summary["record_consistency"], "verified")
        self.assertEqual(summary["ownership_cases"], 4)
        self.assertEqual(summary["candidate_pairs"], 3)
        self.assertEqual(summary["shutdown_sites"], 5)
        self.assertEqual(summary["mcdc_records"], 0)
        self.assertEqual(summary["negative_controls_rejected"], [
            "source provenance", "case identity", "sample consistency", "compiled counts",
            "condition mapping", "candidate target", "unsupported coverage claim",
            "shutdown mapping",
        ])

    def test_tampered_collector_binding_is_rejected(self):
        altered = copy.deepcopy(self.record)
        altered["collector_sha256"] = "0" * 64

        with self.assertRaisesRegex(ValueError, "collector differs"):
            record_check.validate_record(altered)

    def test_changed_held_owner_field_is_rejected(self):
        altered = copy.deepcopy(self.record)
        altered["cases"]["udp_owner"]["owner_state"]["tcp_streams"] = 1

        with self.assertRaisesRegex(ValueError, "owner state differs"):
            record_check.validate_record(altered)

    def test_mcdc_promotion_is_rejected(self):
        altered = copy.deepcopy(self.record)
        altered["profiles"]["zero"]["quiescent"]["mcdc_records"] = 3

        with self.assertRaisesRegex(ValueError, "unsupported native MC/DC credit"):
            record_check.validate_record(altered)

    def test_shutdown_mapping_tracks_source_lines_in_the_capture_snapshot(self):
        source = record_check._git_bytes(
            ROOT, self.record["source_commit"], record_check.DAEMON_SOURCE,
        ).decode().splitlines()
        original = record_check.expected_shutdown(source)
        shifted_source = ["// inserted source line", *(f"  {line}" for line in source)]
        shifted = record_check.expected_shutdown(shifted_source)

        self.assertEqual(
            [(row[1], row[2]) for row in shifted],
            [(row[1] + 1, row[2] + 2) for row in original],
        )
        retained = [
            (site["compiled_occurrence"], site["line"], site["column"],
             site["true_count"], site["false_count"])
            for site in self.record["profiles"]["zero"]["shutdown"]
        ]
        self.assertEqual(retained, original)

    def test_native_mapping_tracks_source_lines_and_columns_in_the_capture_snapshot(self):
        source = record_check._git_bytes(
            ROOT, self.record["source_commit"], record_check.NATIVE_SOURCE,
        ).decode().splitlines()
        original_line, original_columns = record_check.native_quiescent_location(source)
        shifted_source = ["// inserted source line", *(f"  {line}" for line in source)]
        shifted_line, shifted_columns = record_check.native_quiescent_location(shifted_source)

        self.assertEqual(shifted_line, original_line + 1)
        self.assertEqual(shifted_columns, tuple(column + 2 for column in original_columns))
        retained = self.record["profiles"]["zero"]["quiescent"]
        self.assertEqual(retained["line"], original_line)
        self.assertEqual(
            tuple(condition["column"] for condition in retained["conditions"]),
            original_columns,
        )


if __name__ == "__main__":
    unittest.main()
