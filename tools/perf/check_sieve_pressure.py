"""Replay the S05-CACHE-ADMISSION-001 lock-interior trial without timing a new run."""

import hashlib
import json
from pathlib import Path
from statistics import median
import subprocess


ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "evidence/s05/sieve-pressure-7d5d2f89/pressure.json"
DIGEST = "3d131b98a4fa322c56ba9f5ff95ad54ebc9d1c71a4cfc8cbeffc32ba8b064c89"
CASES = ("visited 64 1", "visited 1024 1", "visited 16384 1", "visited 4096 8", "cold 1024 1")
MIX = [
    f"mix {policy} {size} {size * 16} {refetches}"
    for size in (64, 1024, 4096, 16384)
    for policy, refetches in (("fifo", 23 * size // 2), ("sieve", 0))
]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def blob_digest(commit, path):
    data = subprocess.check_output(["git", "show", f"{commit}:{path}"], cwd=ROOT)
    return hashlib.sha256(data).hexdigest()


def summarize(runs):
    require([run["arm"] for run in runs] == list("ABBAABBA"), "paired run order differs")
    samples = {case: {"A": [], "B": []} for case in CASES}
    for run in runs:
        require(type(run["exit_code"]) is int and run["exit_code"] == 0, "failed trial process")
        lines = run["stdout"]
        require(lines[len(CASES):] == MIX, "hot refetch or unique fill count differs")
        for case, line in zip(CASES, lines[:len(CASES)], strict=True):
            prefix = f"hold {case} "
            require(line.startswith(prefix), "pressure schedule differs")
            timings = json.loads(line[len(prefix):])
            require(type(timings) is list and len(timings) == 101 and
                    all(type(t) is int and t > 0 for t in timings), "invalid pressure samples")
            samples[case][run["arm"]].append(sorted(timings))
    for case, arms in samples.items():
        # A and B have one observation each in every pair, in either order.
        ratios = [b[99] / a[99] for a, b in zip(arms["A"], arms["B"], strict=True)]
        for arm, runs in arms.items():
            print(case, arm, "median ns", median(row[50] for row in runs),
                  "p99 ns", median(row[99] for row in runs), "all p99", [row[99] for row in runs])
        print("paired p99 ratio", median(ratios), "range", min(ratios), max(ratios))
        if case == "visited 16384 1":
            require(median(ratios) <= 0.50, "large-cache trial criterion missed")


def verify():
    raw = REPORT.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == DIGEST, "retained trial changed")
    report = json.loads(raw)
    for build in report["builds"].values():
        for path, key in (("Cargo.lock", "cargo_lock_sha256"), ("crates/tdns-cache/src/lib.rs", "source_sha256")):
            require(blob_digest(build["commit"], path) == build[key], f"trial source differs for {path}")
    candidate = report["builds"]["B"]["commit"]
    require(blob_digest(candidate, "tools/perf/sieve_pressure.rs") == report["harness_sha256"],
            "trial harness differs")
    summarize(report["runs"])


if __name__ == "__main__":
    verify()
