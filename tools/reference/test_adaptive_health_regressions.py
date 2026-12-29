"""Source and scope rejection controls for adaptive-health evidence."""

from copy import deepcopy
import json
import unittest

from verify_adaptive_health_regressions import DEFAULT_REPORT, verify


class AdaptiveHealthEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.report = json.loads(DEFAULT_REPORT.read_text())

    def test_source_bound_candidate_regressions(self):
        result = verify(self.report)
        self.assertEqual(result["regressions"], 15)
        self.assertEqual(result["qualification_credit"], 0)
        self.assertEqual(result["original_comparison"], "not performed")

    def test_q046_tree_repeats_cover_the_same_cases_in_distinct_runs(self):
        first, repeat = [
            json.loads((DEFAULT_REPORT.parent / f"adaptive-health-regressions-{commit}.json").read_bytes())
            for commit in ("881ed37d", "a6c4c725")
        ]
        for report in (first, repeat):
            self.assertEqual(verify(report)["regressions"], 14)
        self.assertEqual(first["runtime_source"], repeat["runtime_source"])
        for left, right in zip(first["executions"], repeat["executions"], strict=True):
            self.assertEqual(left["tests"], right["tests"])
            self.assertNotEqual(left["complete_run_log_sha256"], right["complete_run_log_sha256"])

    def test_historical_v2_report_remains_verifiable(self):
        report = json.loads(
            (DEFAULT_REPORT.parent / "adaptive-health-regressions-0b2a9628.json").read_text()
        )
        result = verify(report)
        self.assertEqual(result["regressions"], 13)
        self.assertEqual(result["independent_review"], "pending")

    def test_archive_cannot_qualify_another_runtime(self):
        old = json.loads((DEFAULT_REPORT.parent / "adaptive-health-regressions-2cb17e64.json").read_bytes())
        self.assertEqual(verify(old)["regressions"], 14)
        with self.assertRaisesRegex(ValueError, "runtime source differs from current"):
            verify(old, require_current=True)

    def test_v4_archive_keeps_its_original_eight_health_cases(self):
        old = json.loads((DEFAULT_REPORT.parent / "adaptive-health-regressions-444142c3.json").read_bytes())
        self.assertEqual(verify(old)["regressions"], 14)

    def test_target_mask_regression_and_source_are_required(self):
        report = deepcopy(self.report)
        units = report["executions"][1]
        units["tests"].remove("health::tests::s05_multi_cap_target_mask_rejects_unrepresentable_indices")
        units["summary"]["passed"] -= 1
        with self.assertRaisesRegex(ValueError, "command or case IDs differ"):
            verify(report)
        for path in ("health.rs", "health/encrypted.rs"):
            report = deepcopy(self.report)
            del report["input_sha256"][f"crates/tdns-resolver/src/{path}"]
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "source digest differs"):
                verify(report)

    def test_profile_override_must_be_retained(self):
        report = deepcopy(self.report)
        del report["executions"][1]["environment"]["CARGO_PROFILE_DEV_DEBUG"]
        with self.assertRaisesRegex(ValueError, "build environment differs"):
            verify(report)

    def test_rejects_mismatched_runtime_tree(self):
        report = deepcopy(self.report)
        report["runtime_source"]["crates"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "runtime source tree differs"):
            verify(report)

    def test_rejects_changed_source_input_digest(self):
        report = deepcopy(self.report)
        path = next(iter(report["input_sha256"]))
        report["input_sha256"][path] = "0" * 64
        with self.assertRaisesRegex(ValueError, "source digest differs"):
            verify(report)

    def test_rejects_removed_or_reordered_test_case(self):
        report = deepcopy(self.report)
        report["executions"][0]["tests"].pop()
        with self.assertRaisesRegex(ValueError, "command or case IDs differ"):
            verify(report)

    def test_rejects_unqualified_performance_or_review_claim(self):
        report = deepcopy(self.report)
        report["qualification_credit"] = 1
        with self.assertRaisesRegex(ValueError, "overstates"):
            verify(report)

    def test_rejects_missing_complete_run_digest(self):
        report = deepcopy(self.report)
        report["executions"][1]["complete_run_log_sha256"] = "not-a-digest"
        with self.assertRaisesRegex(ValueError, "invalid SHA-256 digest"):
            verify(report)


if __name__ == "__main__":
    unittest.main()
