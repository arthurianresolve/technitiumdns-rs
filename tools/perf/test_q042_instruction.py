"""Offline validation tests for the Q042 Callgrind diagnostic."""

import copy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from q042 import instruction_trial as bench


class InstructionTrialTests(unittest.TestCase):
    def report(self):
        rows = []
        for pair, position, actor in bench.schedule():
            profiles = {
                profile: {
                    "queries": bench.QUERIES,
                    "verified_replies": bench.QUERIES,
                    "control_instructions": 2000,
                    "control_stat_instructions": 2000,
                    "control_dump_delta": 0,
                    "control_profile_file": "callgrind.out.1",
                    "control_profile_sha256": "d" * 64,
                    "stat_instructions": 120000 + pair * 100 + position * 10,
                    "profile_dump_delta": 0,
                    "profiled_instructions": 120000 + pair * 100 + position * 10,
                    "callgrind_profile_file": f"callgrind.out.{bench.profile_order(pair).index(profile) + 2}",
                    "callgrind_profile_sha256": "b" * 64,
                    "daemon_instructions": 118000 + pair * 100 + position * 10,
                    "instructions_per_reply": round(
                        (118000 + pair * 100 + position * 10) / bench.QUERIES, 3),
                    "peer_before": {"peer": {bench.POSITIVE: 1, bench.NEGATIVE: 1}},
                    "peer_after": {"peer": {bench.POSITIVE: 1, bench.NEGATIVE: 1}},
                }
                for profile in bench.PROFILES
            }
            rows.append({
                "pair": pair,
                "position": position,
                "actor": actor,
                "binary_sha256": "a" * 64,
                "valgrind_log_sha256": "c" * 64,
                "profile_order": list(bench.profile_order(pair)),
                "profiles": profiles,
            })
        return {
            "schema": 1,
            "case": "Q042",
            "target_credit": 0,
            "event": bench.EVENT,
            "metric": "Valgrind Callgrind user-space instruction references (Ir) per verified DNS reply",
            "queries_per_profile": bench.QUERIES,
            "pairs": bench.PAIRS,
            "captured_at_utc": "2027-01-02T00:00:00+00:00",
            "finished_at_utc": "2027-01-02T00:01:00+00:00",
            "valgrind": "valgrind-3.24.0",
            "callgrind_control": "callgrind_control-3.24.0",
            "host": {"os": "Linux", "architecture": "x86_64", "cpu_model": "test CPU",
                     "process_affinity": [2], "daemon_cpu": 3, "generator_cpu": 2},
            "drivers": bench.drivers(),
            "profiling_command": bench.profiling_command(),
            "build": {"builds": {actor: {"sha256": "a" * 64} for actor in bench.allocator.ACTORS}},
            "rows": rows,
        }

    def test_schedule_balances_all_build_positions(self):
        schedule = bench.schedule()
        self.assertEqual(len(schedule), 36)
        self.assertEqual(len({(pair, actor) for pair, _, actor in schedule}), 36)
        for position in range(len(bench.allocator.ACTORS)):
            self.assertEqual(
                {actor for _, slot, actor in schedule if slot == position},
                set(bench.allocator.ACTORS),
            )

    def test_instruction_parser_sums_thread_counters(self):
        output = "Totals:    Ir\n   Th 1  1,234\n   Th 2  5,678\n"
        self.assertEqual(bench.instruction_count(output), 6912)
        with self.assertRaisesRegex(ValueError, "Ir event"):
            bench.instruction_count("Totals: Dr\n   Th 1  2\n")
        with self.assertRaisesRegex(ValueError, "no per-thread"):
            bench.instruction_count("Totals:    Ir\n")

    def test_raw_profile_must_bind_event_and_named_sample(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "callgrind.out"
            path.write_text("events: Ir\ndesc: Trigger: dump q042-positive\ntotals: 1,234\n")
            self.assertEqual(bench.callgrind_total(path, "positive"), 1234)
            path.write_text("events: Dr\ndesc: Trigger: dump q042-negative\ntotals: 99\n")
            with self.assertRaisesRegex(ValueError, "incomplete for positive"):
                bench.callgrind_total(path, "positive")

    def test_raw_output_must_remain_private(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(ValueError, "ignored .reference"):
                bench.require_private_output(Path(temporary) / "callgrind")

    def test_profile_summaries_keep_builds_and_pairing(self):
        rows = []
        for pair in range(bench.PAIRS):
            for position, actor in enumerate(bench.order(pair)):
                rows.append({
                    "pair": pair,
                    "position": position,
                    "actor": actor,
                    "profiles": {
                        profile: {"instructions_per_reply": 1000.0 if actor == "stock" else 900.0}
                        for profile in bench.PROFILES
                    },
                })
        result = bench.summarize(rows)
        for profile in bench.PROFILES:
            self.assertEqual(result[profile]["instructions_per_reply"]["stock"]["median"], 1000.0)
            self.assertEqual(result[profile]["instructions_per_reply"]["mimalloc"]["median"], 900.0)
            self.assertEqual(result[profile]["paired_ratio_vs_stock"]["mimalloc"]["median"], 0.9)
            self.assertEqual(result[profile]["paired_ratio_vs_stock"]["mimalloc"]["pairs"], bench.PAIRS)

    def test_validator_rejects_missing_or_tampered_sample(self):
        record = self.report()
        with patch.object(bench.allocator, "verify_build"):
            summary = bench.validate(record, Path("unused"))
            self.assertEqual(set(summary), set(bench.PROFILES))
            broken = copy.deepcopy(record)
            broken["rows"][0]["profiles"]["positive"]["verified_replies"] -= 1
            with self.assertRaisesRegex(ValueError, "incomplete or invalid"):
                bench.validate(broken, Path("unused"))
            broken = copy.deepcopy(record)
            broken["rows"].pop()
            with self.assertRaisesRegex(ValueError, "row inventory"):
                bench.validate(broken, Path("unused"))

    def test_validator_binds_raw_artifact_files(self):
        record = self.report()
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            profiles = []
            for row in record["rows"]:
                artifact_dir = output / f"pair-{row['pair'] + 1:02d}-{row['actor']}"
                artifact_dir.mkdir()
                profile = artifact_dir / "callgrind.out"
                log = artifact_dir / "valgrind.log"
                profile.write_bytes(f"profile-{row['pair']}-{row['actor']}".encode())
                log.write_bytes(f"log-{row['pair']}-{row['actor']}".encode())
                row["valgrind_log_sha256"] = bench.sha256(log)
                control = artifact_dir / "callgrind.out.1"
                control.write_text("events: Ir\ndesc: Trigger: dump q042-control\ntotals: 2000\n")
                for sample in row["profiles"].values():
                    sample["control_profile_sha256"] = bench.sha256(control)
                for name, sample in row["profiles"].items():
                    raw = artifact_dir / sample["callgrind_profile_file"]
                    raw.write_text(
                        "events: Ir\n"
                        f"desc: Trigger: dump q042-{name}\n"
                        f"totals: {sample['profiled_instructions']}\n"
                    )
                    sample["callgrind_profile_sha256"] = bench.sha256(raw)
                    if row["pair"] == 0 and row["position"] == 0 and name == "positive":
                        profiles.append(raw)
            with patch.object(bench.allocator, "verify_build"):
                bench.validate(record, Path("unused"), output)
                profiles[0].write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "raw profile changed"):
                    bench.validate(record, Path("unused"), output)


if __name__ == "__main__":
    unittest.main()
