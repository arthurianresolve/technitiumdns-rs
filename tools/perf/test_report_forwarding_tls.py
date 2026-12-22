"""Independent examples and rejection controls for diagnostic reporting."""

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

import report_forwarding_tls as reporter


def profile():
    return [
        {"kind": "provenance", "profile_version": 2, "commit": "a" * 40, "dirty": False,
         "binary_sha256": "b" * 64, "harness_sha256": "c" * 64,
         "lock_sha256": "d" * 64, "host": "synthetic host", "python": "3.13",
         "openssl": "synthetic TLS peer", "runs": 1, "questions": 4,
         "path": "selected DoT forwarding", "status": "diagnostic, not S15 release acceptance"},
        {"kind": "trial", "run": 1, "cold_us": [10, 20, 30, 40], "warm_us": [1, 2, 3, 4],
         "cold_p50_us": 25, "cold_p95_us": 40, "warm_p50_us": 2.5, "warm_p95_us": 4,
         "tls_handshakes_after_cold": 1, "tls_handshakes_after_warm": 1, "upstream_after_warmup": 1, "upstream_after_cold": 5, "upstream_queries": 5},
    ]


def encode(rows):
    return ("\n".join(json.dumps(row) for row in rows) + "\n").encode()


class ReportTests(unittest.TestCase):
    def test_known_latencies_and_peer_work(self):
        data = encode(profile())
        report = reporter.summarize(data)
        self.assertEqual(report["scenarios"]["cold"], {
            "samples": 4, "min_us": 10, "p50_us": 25, "p95_us": 40,
            "p99_us": 40, "max_us": 40,
        })
        self.assertEqual(report["scenarios"]["warm"]["p50_us"], 2.5)
        self.assertEqual(report["per_run"][0]["upstream_queries"], 5)
        self.assertEqual(report["trials"][0]["cold_us"], [10, 20, 30, 40])
        self.assertEqual(report["input_sha256"], hashlib.sha256(data).hexdigest())
        rendered = reporter.markdown(report)
        self.assertIn("| DoT cache miss | 4 | 25 | 40 | 40 | 10 | 40 |", rendered)
        self.assertIn("no confidence interval", rendered)
        self.assertIn("Producer exit status requires the run log", rendered)

    def test_pools_raw_samples_and_retains_each_run(self):
        rows = profile()
        rows[0]["runs"] = 2
        second = copy.deepcopy(rows[1])
        second.update(run=2, cold_us=[50, 60, 70, 80], cold_p50_us=65, cold_p95_us=80,
                      tls_handshakes_after_cold=5, tls_handshakes_after_warm=5)
        rows.append(second)
        report = reporter.summarize(encode(rows))
        self.assertEqual(report["scenarios"]["cold"]["p50_us"], 45)
        self.assertEqual(report["scenarios"]["cold"]["p95_us"], 80)
        self.assertEqual(report["scenarios"]["cold"]["samples"], 8)
        self.assertEqual([row["tls_handshakes"] for row in report["per_run"]], [1, 5])

    def test_partial_duplicate_and_unexpected_rows_reject(self):
        rows = profile()
        for invalid in ([], rows[:1], rows[1:], rows + rows[1:], rows + [rows[0]],
                        [rows[0], {**rows[1], "run": 2}],
                        [rows[0], {**rows[1], "kind": "failure"}], [[], rows[1]]):
            with self.subTest(rows=invalid), self.assertRaises(ValueError):
                reporter.summarize(encode(invalid))

    def test_changed_observations_reject(self):
        controls = [
            ("cold_us", [10, 20, 30]), ("warm_us", [1, 2, 3, 99]),
            ("cold_p50_us", 26), ("warm_p95_us", 5), ("warm_p50_us", float("nan")),
            ("cold_us", [10, 20, 30, -1]), ("warm_us", [True, 2, 3, 4]),
            ("cold_us", [10, 20, 30, float("inf")]), ("run", True),
            ("upstream_after_cold", 4), ("upstream_after_warmup", 2), ("upstream_queries", 6), ("upstream_queries", True),
            ("tls_handshakes_after_cold", 0), ("tls_handshakes_after_cold", 6),
            ("tls_handshakes_after_warm", 2),
        ]
        for field, value in controls:
            rows = profile()
            rows[1][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                reporter.summarize(encode(rows))

    def test_missing_and_invalid_provenance_reject(self):
        for field in profile()[0]:
            rows = profile()
            del rows[0][field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                reporter.summarize(encode(rows))
        for field, value in (("commit", "dev"), ("binary_sha256", "b" * 63),
                             ("runs", 0), ("questions", 1001), ("dirty", "false"),
                             ("path", "another workload"), ("status", "accepted")):
            rows = profile()
            rows[0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                reporter.summarize(encode(rows))

    def test_dirty_source_remains_visible_without_a_pass_verdict(self):
        rows = profile()
        rows[0]["dirty"] = True
        report = reporter.summarize(encode(rows))
        self.assertEqual(report["status"], "diagnostic")
        self.assertIn("Source is dirty; comparison is unverified.", report["limitations"])
        self.assertIn("dirty: `true`", reporter.markdown(report))

    def test_cli_writes_both_formats_and_rejects_bad_input_without_replacing_them(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, folder = root / "raw.jsonl", root / "report"
            output, markdown = folder / "report.json", folder / "report.md"
            source.write_bytes(encode(profile()))
            command = [sys.executable, "-B", reporter.__file__, str(source), "--output-dir", str(folder)]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            original = (output.read_bytes(), markdown.read_bytes())
            self.assertEqual(json.loads(original[0])["status"], "diagnostic")
            original_data = source.read_bytes()
            for invalid in (original_data, b"{broken json", encode(profile()[:1])):
                source.write_bytes(invalid)
                result = subprocess.run(command, capture_output=True, text=True)
                self.assertEqual(result.returncode, 1)
                self.assertIn("DoT report rejected", result.stderr)
                self.assertEqual((output.read_bytes(), markdown.read_bytes()), original)

    def test_cli_refuses_to_overwrite_the_raw_record(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "raw.jsonl"
            original = encode(profile())
            source.write_bytes(original)
            result = subprocess.run([sys.executable, "-B", reporter.__file__, str(source),
                                     "--output-dir", str(source)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(source.read_bytes(), original)

    def test_failed_second_format_leaves_no_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(reporter, "markdown", side_effect=OSError("write failed")):
                with self.assertRaises(OSError):
                    reporter.publish(reporter.summarize(encode(profile())), root / "report")
            self.assertEqual(list(root.iterdir()), [])

    def test_legacy_requires_known_harness_and_has_no_phase_attribution(self):
        rows = profile()
        del rows[0]["profile_version"]
        with self.assertRaises(ValueError):
            reporter.summarize(encode(rows))
        rows[0]["harness_sha256"] = reporter.LEGACY_HARNESS
        for key in ("upstream_after_warmup", "upstream_after_cold"):
            del rows[1][key]
        report = reporter.summarize(encode(rows))
        self.assertFalse(report["phase_peer_work_observed"])
        self.assertIn("Warm repeat", reporter.markdown(report))

    def test_ambiguous_json_rejected(self):
        for raw in (b'{"kind":1,"kind":2}', b'{"value":NaN}'):
            with self.assertRaisesRegex(ValueError, "duplicate JSON|non-finite"):
                reporter.summarize(raw)


if __name__ == "__main__":
    unittest.main()
