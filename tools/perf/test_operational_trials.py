"""Rejection controls for packet identity, publication and the cache sweep."""
import json
from collections import OrderedDict
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from profile_forwarding_tls import query_wire, reply_for, verify_reply
import report_forwarding_tls as reporter
from run_operational_trials import cache_trial, recency_results, warm_cache_report
from test_report_forwarding_tls import encode, profile


class OperationalTests(unittest.TestCase):
    def test_warm_cache_report_requires_both_zero_peer_rows_and_same_binary(self):
        names = ("positive.cache.example", "negative.cache.example")
        counts = dict.fromkeys(names, 1)
        rows = []
        for index, name in enumerate(names):
            samples = [dict(query_id=3 + index * 101 + offset, elapsed_ns=10,
                            remaining_ttl=60 - offset // 2, view="default", transport="udp",
                            binary_sha256="candidate", peer_before=counts.copy(),
                            peer_after=counts.copy()) for offset in range(100)]
            rows.append(dict(name=name, warm_queries=100, elapsed_ns=1000, view="default",
                             transport="udp", binary_sha256="candidate",
                             peer_before=counts.copy(), peer_after=counts.copy(), samples=samples))
        report = {"schema": 2, "case": "S15-IO-001", "binary_sha256": "candidate", "rows": rows}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "warm.json"
            path.write_text(json.dumps(report))
            self.assertEqual(warm_cache_report(path, "candidate"), report)
            with self.assertRaisesRegex(ValueError, "identity"):
                warm_cache_report(path, "other")
            report["rows"][1]["samples"][51]["peer_after"][names[1]] = 2
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "interval differs"):
                warm_cache_report(path, "candidate")

            report["rows"][1]["samples"][51]["peer_after"] = counts.copy()
            report["rows"][0]["samples"][20]["remaining_ttl"] = 61
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "interval differs"):
                warm_cache_report(path, "candidate")

            report["rows"][0]["samples"][20]["remaining_ttl"] = 50
            report["rows"][0]["samples"][21]["remaining_ttl"] = 55
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "TTL increased"):
                warm_cache_report(path, "candidate")

    def test_swapped_identity_owner_and_truncation(self):
        query = query_wire(1)
        reply = reply_for(query)
        verify_reply(query, reply)
        wrong_owner = reply.replace(b"\xc0\x0c", b"\xc0\x12")
        truncated = reply[:2] + bytes([reply[2] | 2]) + reply[3:]
        for changed in (reply_for(query_wire(2)), wrong_owner, truncated, reply[:-1], reply + b"x"):
            with self.subTest(wire=changed), self.assertRaises(ValueError):
                verify_reply(query, changed)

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
