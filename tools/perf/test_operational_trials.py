"""Rejection controls for packet identity, publication and the cache sweep."""
import json
from collections import OrderedDict
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import check_warm_cache
from profile_forwarding_tls import query_wire, reply_for, verify_reply
import report_forwarding_tls as reporter
from run_operational_trials import cache_trial, recency_results, warm_cache_report
from test_report_forwarding_tls import encode, profile


class OperationalTests(unittest.TestCase):
    def test_warm_cache_report_requires_four_zero_peer_rows_and_exact_identity(self):
        names = ("positive.cache.example", "negative.cache.example")
        views = ("view-a", "view-b")
        counts = {view: dict.fromkeys(names, 1) for view in views}
        rows = []
        combinations = [(view, name) for view in views for name in names]
        for index, (view, name) in enumerate(combinations):
            first_id = 5 + index * 101
            samples = [dict(query_id=first_id + offset, elapsed_ns=10,
                            remaining_ttl=60 - offset // 2, view=view, transport="udp",
                            binary_sha256="candidate", peer_before=deepcopy(counts),
                            peer_after=deepcopy(counts)) for offset in range(100)]
            rows.append(dict(name=name, warm_queries=100, elapsed_ns=1000, view=view,
                             transport="udp", binary_sha256="candidate",
                             peer_before=deepcopy(counts), peer_after=deepcopy(counts), samples=samples))
        report = {"schema": 3, "case": "S15-IO-001", "binary_sha256": "candidate",
                  "harness_sha256": "checker", "candidate_commit": "candidate-commit",
                  "views": list(views), "rows": rows}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "warm.json"
            path.write_text(json.dumps(report))
            self.assertEqual(warm_cache_report(path, "candidate", "checker", "candidate-commit"), report)
            with self.assertRaisesRegex(ValueError, "identity"):
                warm_cache_report(path, "other", "checker", "candidate-commit")
            with self.assertRaisesRegex(ValueError, "identity"):
                warm_cache_report(path, "candidate", "other-checker", "candidate-commit")
            report["rows"][0]["samples"][0]["query_id"] = 65536
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "interval differs"):
                warm_cache_report(path, "candidate", "checker", "candidate-commit")
            report["rows"][0]["samples"][0]["query_id"] = 5
            report["rows"][0]["peer_before"]["view-a"][names[0]] = True
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "row differs"):
                warm_cache_report(path, "candidate", "checker", "candidate-commit")
            report["rows"][0]["peer_before"]["view-a"][names[0]] = 1
            report["rows"][0]["samples"][51]["peer_after"]["view-a"][names[0]] = 2
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "interval differs"):
                warm_cache_report(path, "candidate", "checker", "candidate-commit")

            report["rows"][0]["samples"][51]["peer_after"] = deepcopy(counts)
            report["rows"][0]["samples"][20]["remaining_ttl"] = 61
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "interval differs"):
                warm_cache_report(path, "candidate", "checker", "candidate-commit")

            report["rows"][0]["samples"][20]["remaining_ttl"] = 50
            report["rows"][0]["samples"][21]["remaining_ttl"] = 55
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "TTL increased"):
                warm_cache_report(path, "candidate", "checker", "candidate-commit")

            report["rows"][0]["samples"][21]["remaining_ttl"] = 49
            for offset, sample in enumerate(report["rows"][2]["samples"]):
                sample["query_id"] = report["rows"][0]["samples"][0]["query_id"] + offset
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "not unique"):
                warm_cache_report(path, "candidate", "checker", "candidate-commit")

            for offset, sample in enumerate(report["rows"][2]["samples"]):
                sample["query_id"] = 207 + offset
            report["rows"][2]["view"] = "view-a"
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "row differs"):
                warm_cache_report(path, "candidate", "checker", "candidate-commit")

    def test_swapped_identity_owner_and_truncation(self):
        query = query_wire(1)
        reply = reply_for(query)
        verify_reply(query, reply)
        wrong_owner = reply.replace(b"\xc0\x0c", b"\xc0\x12")
        truncated = reply[:2] + bytes([reply[2] | 2]) + reply[3:]
        for changed in (reply_for(query_wire(2)), wrong_owner, truncated, reply[:-1], reply + b"x"):
            with self.subTest(wire=changed), self.assertRaises(ValueError):
                verify_reply(query, changed)

    def test_warm_cache_answer_rejects_trailing_wire_bytes(self):
        query = check_warm_cache.question(check_warm_cache.POSITIVE, 7)
        reply = check_warm_cache.response(query)
        source = ("127.0.0.1", 53)
        self.assertEqual(
            check_warm_cache.verify_answer(query, reply, source, source, check_warm_cache.POSITIVE),
            60,
        )
        with self.assertRaisesRegex(ValueError, "record class, TTL or length"):
            check_warm_cache.verify_answer(query, reply + b"x", source, source, check_warm_cache.POSITIVE)

    def test_concurrent_publication_preserves_one_complete_pair(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, output = root / "raw", root / "report"
            source.write_bytes(encode(profile()))
            cmd = [sys.executable, "-B", reporter.__file__, source, "--output-dir", output]
            with subprocess.Popen(cmd, stderr=subprocess.PIPE) as a, subprocess.Popen(cmd, stderr=subprocess.PIPE) as b:
                a.communicate(timeout=10)
                b.communicate(timeout=10)
                self.assertEqual(sorted([a.returncode, b.returncode]), [0, 1])
            report = json.loads((output / "report.json").read_text())
            self.assertEqual((output / "report.md").read_text(), reporter.markdown(report))
            self.assertEqual(set(root.iterdir()), {source, output})

    def test_cache_sweep_rejects_duplicate_or_missing_combination(self):
        rows = [f"v6={v6} entries={n} reverse={rev} ns/lookup=8"
                for v6 in ("false", "true") for n in (1, 8, 16, 32, 64) for rev in ("false", "true")]
        for invalid in (rows[:-1], rows[:-1] + rows[:1]):
            with patch("subprocess.check_output", return_value="\n".join(invalid)), self.assertRaises(ValueError):
                cache_trial(Path("trial"), Path("."))

    def test_recency_counts_match_independent_eviction_model(self):
        lines = []
        for trace in ("resident", "scan", "hot_scan"):
            counts = {}
            for policy in ("fifo", "promote"):
                cache = OrderedDict()
                misses = writes = 0
                hot = 0
                for i in range(32768):
                    if trace == "scan" or (trace == "hot_scan" and i % 4 == 3):
                        key = ("scan", i)
                    else:
                        key = ("resident", hot % 32)
                        hot += 1
                    if key not in cache:
                        misses += 1
                        if len(cache) == 64:
                            cache.popitem(last=False)
                    elif policy == "fifo":
                        continue
                    cache[key] = True
                    cache.move_to_end(key)
                    writes += 1
                counts[policy] = (misses, writes)
            for pair in range(4):
                for policy in (("fifo", "promote") if pair % 2 == 0 else ("promote", "fifo")):
                    misses, writes = counts[policy]
                    lines.append(f"{trace} {pair} {policy} 32768 {misses} {writes} 1000")
        self.assertEqual(len(recency_results("\n".join(lines))), 24)
        for invalid in (lines[:-1], lines[:1] + lines, lines[::-1],
                        [lines[0].replace("32 32 ", "31 31 "), *lines[1:]]):
            with self.assertRaises(ValueError):
                recency_results("\n".join(invalid))
