"""Regression checks for Q046's compiled native-socket quiescence evidence."""

import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/decision-coverage"))

import q046_native_quiescence_release as coverage  # noqa: E402


class NativeQuiescenceReleaseTests(unittest.TestCase):
    def test_shutdown_mapping_rejects_an_empty_compiled_region(self):
        with self.assertRaisesRegex(ValueError, "shutdown compiled mapping is empty"):
            coverage.mapped_shutdown({"data": [{"functions": []}]})

    def test_shutdown_mapping_tracks_the_live_source_condition_span(self):
        spans = coverage.shutdown_spans()
        self.assertEqual(len(spans), 1)
        start, end = spans[0]
        occurrence = "_RNCNvCs2rjIUAVAENJ_5tdnsd3run0B3_"
        source = str((ROOT / coverage.DAEMON_SOURCE).resolve())
        export = {
            "data": [{
                "functions": [{
                    "name": occurrence,
                    "count": 1,
                    "filenames": [source],
                    "branches": [
                        [start, 16, 0, 0, 1, 0, 0, 0, 4],
                        [end, 24, 0, 0, 1, 0, 0, 0, 4],
                        [end + 1, 1, 0, 0, 1, 0, 0, 0, 4],
                    ],
                }]
            }]
        }

        self.assertEqual(
            coverage.mapped_shutdown(export),
            [
                dict(compiled_occurrence=occurrence, line=start, column=16,
                     true_count=1, false_count=0),
                dict(compiled_occurrence=occurrence, line=end, column=24,
                     true_count=1, false_count=0),
            ],
        )

    def test_resource_parser_checks_the_reported_quiescence_value(self):
        line = (
            "native_socket_ownership version=1 sampling=best_effort "
            "scope=native_non_pool_udp_tcp udp_sockets=0 tcp_streams=0 "
            "tcp_connecting=1 quiescent=false other_transports=unavailable"
        )

        self.assertEqual(coverage.parse_resource(line), (0, 0, 1))

        with self.assertRaisesRegex(ValueError, "quiescence"):
            coverage.parse_resource(line.replace("quiescent=false", "quiescent=true"))

    def test_quiescent_conditions_map_to_one_compiled_occurrence(self):
        source = (ROOT / coverage.NATIVE_SOURCE).read_text().splitlines()
        line = next(
            number
            for number, text in enumerate(source, 1)
            if text.strip()
            == "self.udp_sockets == 0 && self.tcp_streams == 0 && self.tcp_connecting == 0"
        )
        occurrence = "_RNvMNtCsdIJKoI42nIE_13tdns_resolver14native_socketsNtB2_20NativeSocketSnapshot9quiescent"
        branches = [
            [line, column, 0, 0, true_count, false_count, 0, 0, 4]
            for column, true_count, false_count in ((9, 3, 0), (34, 3, 0), (59, 3, 0))
        ]
        export = {
            "data": [{
                "functions": [{
                    "name": occurrence,
                    "count": 3,
                    "filenames": [str(ROOT / coverage.NATIVE_SOURCE)],
                    "branches": branches,
                }]
            }]
        }

        result = coverage.mapped_quiescent(export)

        self.assertEqual(result["compiled_occurrence"], occurrence)
        self.assertEqual(
            [(row["column"], row["true_count"], row["false_count"]) for row in result["conditions"]],
            [(9, 3, 0), (34, 3, 0), (59, 3, 0)],
        )

    def test_quiescent_mapping_rejects_an_incomplete_condition_set(self):
        source = (ROOT / coverage.NATIVE_SOURCE).read_text().splitlines()
        line = next(
            number
            for number, text in enumerate(source, 1)
            if text.strip()
            == "self.udp_sockets == 0 && self.tcp_streams == 0 && self.tcp_connecting == 0"
        )
        export = {
            "data": [{
                "functions": [{
                    "name": "NativeSocketSnapshot::quiescent",
                    "count": 3,
                    "filenames": [str(ROOT / coverage.NATIVE_SOURCE)],
                    "branches": [[line, 9, 0, 0, 3, 0, 0, 0, 4]],
                }]
            }]
        }

        with self.assertRaisesRegex(ValueError, "missing or ambiguous"):
            coverage.mapped_quiescent(export)

    def test_committed_pair_vectors_change_only_the_target_owner(self):
        record = json.loads(
            (ROOT / "evidence/material-improvements/q046-native-quiescence-release.json").read_bytes()
        )
        fields = coverage.REPORT_FIELDS
        zero = tuple(record["cases"]["zero"]["owner_state"][field] for field in fields)

        self.assertEqual(zero, (0, 0, 0))
        self.assertEqual(len(record["candidate_pairs"]), 3)
        self.assertEqual(record["review_status"], "pending independent review")
        self.assertEqual(record["coverage_status"], "candidate compiled branch mapping; no accepted MC/DC pairs")

        for pair in record["candidate_pairs"]:
            with self.subTest(condition=pair["condition"]):
                state = tuple(
                    record["cases"][pair["non_quiescent"]]["owner_state"][field]
                    for field in fields
                )
                changed = [index for index, (left, right) in enumerate(zip(zero, state, strict=True)) if left != right]
                self.assertEqual(changed, [pair["condition"] - 1])
                self.assertEqual(pair["baseline"], "zero")


if __name__ == "__main__":
    unittest.main()
