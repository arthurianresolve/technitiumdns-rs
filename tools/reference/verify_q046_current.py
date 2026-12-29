#!/usr/bin/env python3
"""Rebuild the committed Q046 comparison and check its Rust source binding."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

from compare_policy_lists import require


ROOT = Path(__file__).resolve().parents[2]
SOURCE_PATHS = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "crates",
    "vendor",
    "tools/reference/capture_q046_candidate_resource.sh",
    "tools/reference/compare_q046_resource_reporting.py",
    "tools/reference/compare_original_resource_reporting.py",
    "tools/reference/verify_q046_current.py",
    "evidence/material-improvements/original-resource-input.json",
)
FOLDER = ROOT / "evidence/material-improvements"


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def verify(root: Path = ROOT) -> dict:
    folder = root / "evidence/material-improvements"
    candidate_a = folder / "candidate-resource-report-a.json"
    candidate_b = folder / "candidate-resource-report-b.json"
    original = folder / "original-resource-reporting/observations.json"
    original_comparison = folder / "original-resource-reporting/comparison.json"
    comparison = folder / "candidate-resource-comparison.json"
    expected = json.loads(comparison.read_bytes())
    require(expected.get("schema") == "q046-resource-comparison-v4",
            "Q046 current comparison requires native socket ownership (schema v4)")
    original_expected = json.loads(original_comparison.read_bytes())
    source_commit = expected["candidate_source_commit"]
    require(len(source_commit) == 40 and all(c in "0123456789abcdef" for c in source_commit),
            "Q046 candidate source commit is malformed")
    require(subprocess.run(
        ["git", "merge-base", "--is-ancestor", source_commit, "HEAD"], cwd=root,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
    ).returncode == 0, "Q046 candidate source commit is not an ancestor of HEAD")
    require(subprocess.run(
        ["git", "diff", "--quiet", source_commit, "HEAD", "--", *SOURCE_PATHS], cwd=root,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
    ).returncode == 0, "Q046 runtime or observer inputs changed after the candidate capture")
    dirty = git("status", "--porcelain", "--untracked-files=all", "--", *SOURCE_PATHS)
    ignored = git("ls-files", "--others", "--ignored", "--exclude-standard", "--", ".cargo")
    require(not dirty and not ignored, "Q046 runtime or observer inputs are dirty or privately overridden")

    with tempfile.TemporaryDirectory(prefix="tdns-q046-verify-") as temporary:
        output = Path(temporary)
        command = [
            sys.executable,
            "-B",
            str(root / "tools/reference/compare_q046_resource_reporting.py"),
            str(candidate_a),
            str(candidate_b),
            "--original",
            str(original),
            "--original-comparison",
            str(original_comparison),
            "--output-dir",
            str(output),
            "--controls",
        ]
        result = subprocess.run(command, cwd=root, text=True, capture_output=True, check=True)
        replay = json.loads((output / "candidate-resource-comparison.json").read_bytes())
        require(replay == expected, "Q046 paired comparison differs from its committed report")
        for label in ("a", "b"):
            retained = folder / f"candidate-resource-report-{label}.json"
            require((output / retained.name).read_bytes() == retained.read_bytes(),
                    f"Q046 candidate {label} report differs from the compared capture")
        summary = json.loads(result.stdout)

    require(summary == {
        "verdict": expected["verdict"],
        "field_mappings": 13,
        "candidate_captures": 2,
        "negative_controls_rejected": len(expected["negative_controls_rejected"]),
        "review_status": "pending",
    }, "Q046 verifier summary differs")
    return {
        "candidate_source_commit": source_commit,
        "field_mappings": summary["field_mappings"],
        "candidate_captures": summary["candidate_captures"],
        "candidate_controls_rejected": summary["negative_controls_rejected"],
        "original_controls_rejected": len(original_expected["negative_controls_rejected"]),
        "independent_review": expected["independent_review"],
    }


if __name__ == "__main__":
    try:
        print(json.dumps(verify(), indent=2))
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(f"Q046 current comparison: {error}", file=sys.stderr)
        raise SystemExit(1)
