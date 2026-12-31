"""Reject corrupted or overstated retained Q046 compiled-map metadata."""

import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/reference"))
sys.path.insert(0, str(ROOT / "tools/decision-coverage"))

import verify_q046_quiescence_record as record_check
import verify_q046_shutdown_live as shutdown_check
import q046_native_quiescence_release as collector


class Q046QuiescenceRecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads(record_check.RECORD.read_bytes())

    def test_committed_record_and_rejection_controls(self):
        summary = record_check.verify()

        self.assertEqual(summary["record_consistency"], "verified")
        self.assertEqual(summary["previous_native_quiescence_record_consistency"], "verified")
        self.assertTrue(summary["runtime_source_current"])
        self.assertEqual(summary["shutdown_sites"], 5)
        self.assertEqual(summary["resource_pending_true_count"], 0)
        self.assertEqual(summary["resource_pending_false_count"], 2)
        self.assertEqual(summary["upstream_socket_pending_true_count"], 1)
        self.assertEqual(summary["upstream_socket_pending_false_count"], 2)
        self.assertEqual(summary["settling_deadline_true_count"], 1)
        self.assertEqual(summary["settling_deadline_false_count"], 0)
        self.assertEqual(summary["forwarder_shutdown"]["observations"], 2)
        self.assertGreater(summary["forwarder_shutdown"]["forwarder_false_count"], 0)
        self.assertGreater(summary["forwarder_shutdown"]["forwarder_true_count"], 0)
        self.assertGreater(summary["forwarder_shutdown"]["deadline_false_count"], 0)
        self.assertEqual(summary["forwarder_shutdown"]["mcdc_credit"], "none")
        self.assertEqual(summary["raw_profile_replay"],
                         "not executed by the offline manifest checker")
        self.assertEqual(
            summary["previous_native_quiescence_source_commit"],
            "b98191ba72bf2453b83151f00a2beba480e647f9",
        )
        self.assertFalse(summary["previous_native_quiescence_runtime_source_current"])
        self.assertEqual(
            summary["historical_source_commit"],
            "1e97e134e7cd55457e67c5b39ca0b12026befa50",
        )
        self.assertFalse(summary["historical_runtime_source_current"])
        self.assertEqual(summary["negative_controls_rejected"], [
            "source provenance", "case identity", "sample consistency", "compiled counts",
            "condition mapping", "candidate target", "unsupported coverage claim",
            "shutdown mapping",
        ])
        self.assertEqual(summary["shutdown_negative_controls_rejected"], [
            "owner state", "boolean counter", "sample ambiguity", "compiled occurrence",
            "live deadline", "coverage status",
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

        self.assertEqual(set(shifted), {(line + 1, column + 2) for line, column in original})
        retained = [
            (site["line"], site["column"], site["true_count"], site["false_count"])
            for site in self.record["profiles"]["zero"]["shutdown"]
        ]
        self.assertEqual(
            set(retained),
            {(line, column, true_count, false_count)
             for (line, column), (_, true_count, false_count) in original.items()},
        )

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

    def test_previous_native_record_remains_bound_to_its_capture_commit(self):
        summary = record_check.validate_record(self.record)

        self.assertEqual(summary["source_commit"], "b98191ba72bf2453b83151f00a2beba480e647f9")
        self.assertIn("NativeSocketSnapshot9quiescent", summary["compiled_occurrence"])
        self.assertFalse(summary["runtime_source_current"])

    def test_current_shutdown_record_has_live_owner_and_deadline_observations(self):
        summary = shutdown_check.verify()

        self.assertTrue(summary["runtime_source_current"])
        self.assertEqual(summary["shutdown_sites"], 5)
        self.assertEqual(summary["resource_pending_true_count"], 0)
        self.assertEqual(summary["resource_pending_false_count"], 2)
        self.assertEqual(summary["upstream_socket_pending_true_count"], 1)
        self.assertEqual(summary["upstream_socket_pending_false_count"], 2)
        self.assertEqual(summary["settling_deadline_true_count"], 1)
        self.assertEqual(summary["settling_deadline_false_count"], 0)
        self.assertEqual(summary["independent_review"], "pending independent review")
        self.assertEqual(
            summary["raw_profile_replay"],
            "not executed by the offline manifest checker",
        )
        self.assertEqual(shutdown_check.rejection_controls(
            json.loads(shutdown_check.REPORT.read_bytes()),
        ), [
            "owner state", "boolean counter", "sample ambiguity", "compiled occurrence",
            "live deadline", "coverage status",
        ])

    def test_supplemental_forwarder_record_replays_its_idle_and_held_cases(self):
        report = json.loads(record_check.FORWARDER_RECORD.read_bytes())
        summary = record_check.forwarder_shutdown.validate_report(report)
        replay = json.loads(record_check.FORWARDER_REPLAY_RECORD.read_bytes())
        record_check.forwarder_shutdown.validate_replay_manifest(
            replay, report, record_check.FORWARDER_RECORD,
        )

        self.assertEqual(summary["observations"], 2)
        self.assertGreater(summary["forwarder_false_count"], 0)
        self.assertGreater(summary["forwarder_true_count"], 0)
        self.assertGreater(summary["deadline_true_count"], 0)
        self.assertGreater(summary["deadline_false_count"], 0)
        self.assertEqual(summary["mcdc_credit"], "none")

    def test_supplemental_forwarder_record_rejects_coverage_promotion(self):
        report = json.loads(record_check.FORWARDER_RECORD.read_bytes())
        report["coverage_status"] = "accepted MC/DC coverage"

        with self.assertRaisesRegex(ValueError, "coverage status"):
            record_check.forwarder_shutdown.validate_report(report)

    def test_shutdown_verifier_rejects_boolean_counters_and_ambiguous_samples(self):
        with self.assertRaisesRegex(ValueError, "integer"):
            shutdown_check._strict_int(True, "counter")

        with self.assertRaisesRegex(ValueError, "duplicate"):
            shutdown_check._sample(
                "native_socket_ownership version=1 sampling=best_effort "
                "scope=native_non_pool_udp_tcp udp_sockets=0 tcp_streams=0 "
                "tcp_connecting=1 quiescent=false other_transports=unavailable udp_sockets=0",
                {"udp_sockets": 0, "tcp_streams": 0, "tcp_connecting": 1},
                False,
                "test sample",
            )

    def test_shutdown_report_binds_pre_signal_and_final_owner_states(self):
        current = json.loads(shutdown_check.REPORT.read_bytes())
        summary = shutdown_check.validate_report(current)

        self.assertTrue(summary["runtime_source_current"])
        self.assertEqual(current["case_observation"]["owner_state"], {
            "udp_sockets": 0, "tcp_streams": 0, "tcp_connecting": 1,
        })
        self.assertEqual(current["case_observation"]["shutdown_state"], {
            "udp_sockets": 0, "tcp_streams": 0, "tcp_connecting": 0,
        })

    def test_shutdown_mapper_follows_the_extracted_settling_helper(self):
        source = (ROOT / collector.DAEMON_SOURCE).read_text().splitlines()
        start, end = collector.shutdown_spans()[0]
        branches = []
        for expression, _group in shutdown_check.EXPECTED_SITES:
            matches = [
                (line_number, (
                    source[line_number - 1].find("{") + 1
                    if expression == "while {"
                    else source[line_number - 1].rfind(expression) + 1
                    if expression == "forwarder_pending"
                    else source[line_number - 1].find(expression) + 1
                ))
                for line_number in range(start, end + 1)
                if (source[line_number - 1].strip() == expression
                    if expression == "while {"
                    else (
                        "upstream_sockets_pending || native_resources_pending || forwarder_pending"
                        in source[line_number - 1]
                    )
                    if expression == "forwarder_pending"
                    else expression in source[line_number - 1])
            ]
            self.assertEqual(len(matches), 1, expression)
            line_number, column = matches[0]
            branches.append([
                line_number, column, line_number, column + len(expression),
                1, 1, 0,
            ])

        mapped = collector.mapped_shutdown({"data": [{"functions": [{
            "name": "settle_monitored_resources",
            "filenames": [str((ROOT / collector.DAEMON_SOURCE).resolve())],
            "branches": branches,
        }]}]})

        self.assertEqual(len(mapped), len(shutdown_check.EXPECTED_SITES))
        self.assertEqual(
            {row["compiled_occurrence"] for row in mapped},
            {"settle_monitored_resources"},
        )

    def test_compiled_symbol_is_not_free_form_metadata(self):
        altered = copy.deepcopy(self.record)
        altered["profiles"]["zero"]["quiescent"]["compiled_occurrence"] = "forged"

        with self.assertRaisesRegex(ValueError, "compiled native-socket quiescence occurrence"):
            record_check.validate_record(altered)

    def test_raw_profile_replay_record_is_bound_to_all_artifacts(self):
        report_path = record_check.RECORD
        report = json.loads(report_path.read_bytes())
        replay = json.loads(record_check.REPLAY_RECORD.read_bytes())

        record_check.validate_replay(replay, report, report_path)
        replay["raw_profiles"]["zero"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "replay record differs"):
            record_check.validate_replay(replay, report, report_path)


if __name__ == "__main__":
    unittest.main()
