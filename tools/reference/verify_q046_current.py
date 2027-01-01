#!/usr/bin/env python3
"""Rebuild the committed Q046 comparison and check its Rust source binding."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from compare_policy_lists import require
from q046_source_scope import check_source_freshness


ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / "evidence/material-improvements"


def verify_candidate_lockfile_bindings(
    root: Path, source_commit: str, captures: tuple[dict, ...]
) -> str:
    """Bind every reported lockfile digest to the candidate source commit."""
    result = subprocess.run(
        ["git", "show", f"{source_commit}:Cargo.lock"],
        cwd=root,
        capture_output=True,
        check=True,
    )
    expected = hashlib.sha256(result.stdout).hexdigest()
    require(
        all(
            type(capture) is dict and capture.get("lockfile_sha256") == expected
            for capture in captures
        ),
        "Q046 candidate lockfile digest does not match Cargo.lock at source commit",
    )
    return expected


def verify(root: Path = ROOT) -> dict:
    folder = root / "evidence/material-improvements"
    candidate_a = folder / "candidate-resource-report-a.json"
    candidate_b = folder / "candidate-resource-report-b.json"
    original = folder / "original-resource-reporting/observations.json"
    original_comparison = folder / "original-resource-reporting/comparison.json"
    comparison = folder / "candidate-resource-comparison.json"
    expected = json.loads(comparison.read_bytes())
    require(expected.get("schema") == "q046-resource-comparison-v7",
            "Q046 current comparison requires Recursor, ordinary Resolver, and explicit-peer socket ownership (schema v7)")
    original_expected = json.loads(original_comparison.read_bytes())
    source_commit = expected["candidate_source_commit"]
    require(len(source_commit) == 40 and all(c in "0123456789abcdef" for c in source_commit),
            "Q046 candidate source commit is malformed")
    check_source_freshness(root, source_commit)
    captures = (json.loads(candidate_a.read_bytes()), json.loads(candidate_b.read_bytes()))
    verify_candidate_lockfile_bindings(root, source_commit, captures)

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

    candidate_only_fields = len(expected.get("candidate_only_field_mapping", ()))
    require(candidate_only_fields in (25, 26),
            "Q046 candidate-only resource mapping count is unsupported")
    require(summary == {
        "verdict": expected["verdict"],
        "field_mappings": 13,
        "candidate_only_field_mappings": candidate_only_fields,
        "candidate_captures": 2,
        "negative_controls_rejected": len(expected["negative_controls_rejected"]),
        "review_status": "pending",
    }, "Q046 verifier summary differs")
    return {
        "candidate_source_commit": source_commit,
        "field_mappings": summary["field_mappings"],
        "candidate_only_field_mappings": summary["candidate_only_field_mappings"],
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
