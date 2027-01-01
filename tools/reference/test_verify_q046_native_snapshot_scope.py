"""Check Q046 native-condition source scoping and replay rejection controls."""

import copy
import json
import unittest

import verify_q046_native_snapshot_scope as verifier


class Q046NativeSnapshotScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads(verifier.REPORT.read_bytes())

    def test_scoped_record_validates_all_four_owner_profiles(self):
        summary = verifier.verify(require_current=False)

        self.assertEqual(summary["candidate_commit"], verifier.CANDIDATE_COMMIT)
        self.assertEqual(summary["capture_commit"], verifier.BUILD_COMMIT)
        self.assertEqual(summary["runtime_changes"], ["crates/tdnsd/src/main.rs"])
        self.assertEqual(summary["ownership_cases"], 4)
        self.assertEqual(summary["candidate_pairs"], 3)
        self.assertEqual(summary["mcdc_records"], 0)
        self.assertTrue(summary["method_source_current"])
        self.assertFalse(summary["integrated_daemon_build_current"])
        self.assertEqual(
            summary["capture_build_provenance"],
            "binary and raw-profile digests verified; replay was not performed; Cargo flag environment was not retained",
        )

    def test_source_scope_cannot_hide_other_runtime_changes(self):
        altered = copy.deepcopy(self.record)
        altered["runtime_changes"] = []

        with self.assertRaisesRegex(ValueError, "intervening runtime changes differ"):
            verifier.validate_manifest(altered, replay=False, require_current=False)

    def test_condition_counts_cannot_be_promoted_or_mutated(self):
        altered = copy.deepcopy(self.record)
        altered["profiles"]["udp_owner"]["conditions"][0]["false_count"] = 0

        with self.assertRaisesRegex(ValueError, "condition map differs"):
            verifier.validate_manifest(altered, replay=False, require_current=False)

    def test_negative_controls_keep_candidate_credit_open(self):
        self.assertEqual(
            verifier.rejection_controls(self.record, require_current=False),
            ["runtime scope", "method source", "owner case", "condition counter", "review promotion"],
        )


if __name__ == "__main__":
    unittest.main()
