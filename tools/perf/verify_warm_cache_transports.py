"""Verify a retained S15 two-view warm-cache transport report."""

import argparse
import json
from pathlib import Path
import subprocess

from check_warm_cache_transports import sha256, validate_report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("daemon", type=Path)
    parser.add_argument(
        "--candidate",
        help="Git commit represented by the report; defaults to the checked-out HEAD",
    )
    args = parser.parse_args()
    report = json.loads(args.report.read_text())
    candidate_ref = args.candidate or "HEAD"
    candidate = subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{candidate_ref}^{{commit}}"],
        text=True,
    ).strip()
    binary = sha256(args.daemon.resolve())
    harness = sha256(Path(__file__).with_name("check_warm_cache_transports.py"))
    rows = validate_report(report, candidate_commit=candidate,
                           binary_sha256=binary, harness_sha256=harness)
    print(f"Verified {rows} TCP, DoT, DoH/2 and DoQ warm-cache rows at {candidate}.")


if __name__ == "__main__":
    main()
