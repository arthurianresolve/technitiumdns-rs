#!/usr/bin/env python3
"""Verify source-bound candidate regressions for opt-in adaptive forwarding."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from runtime_source import objects, validate_runtime_source

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REPORT = ROOT / "evidence/s05/adaptive-health-regressions-beb8f437.json"
INPUTS = (
    "crates/tdns-resolver/src/health/adaptive.rs",
    "crates/tdns-resolver/tests/adaptive_forwarding.rs",
    "crates/tdnsd/src/main.rs",
)
PHYSICAL_TESTS = (
    "s05_failure_001_all_impaired_routes_allow_only_one_recovery_probe",
    "s05_failure_001_cancelled_recovery_probe_releases_lease_and_keeps_spacing",
    "s05_failure_001_recovery_waits_for_due_time_and_limits_live_probes",
    "s05_failure_001_success_between_failures_resets_recovery_state",
    "s05_forward_002_latency_preference_retains_delayed_failover",
    "s05_forward_002_settings_are_bounded_and_unknown_fields_rejected",
)
HEALTH_TESTS_V2 = (
    "health::adaptive::tests::s05_failure_001_adaptive_retry_caps_recovery_is_scoped_and_leases_release",
    "health::adaptive::tests::s05_failure_001_cancelled_race_updates_only_a_latency_lower_bound",
    "health::adaptive::tests::s05_forward_002_latency_estimates_and_history_stay_bounded",
    "health::encrypted::s05_failure_001_doh_backoff_requires_a_confirmed_timeout",
    "health::encrypted::s05_failure_001_doq_backoff_requires_a_confirmed_timeout",
    "health::tests::question_backoff_bounds_history_and_rearms_after_recovery",
    "health::tests::s05_failure_001_transport_backoff_is_scoped_and_expires",
)
HEALTH_TESTS_V3 = (
    *HEALTH_TESTS_V2,
    "health::adaptive::tests::s05_failure_001_expired_history_cannot_block_first_request_after_backoff",
)
HEALTH_TESTS_V5 = (
    *HEALTH_TESTS_V3,
    "health::tests::s05_multi_cap_target_mask_rejects_unrepresentable_indices",
)
INPUTS_V5 = (*INPUTS, "crates/tdns-resolver/src/health.rs", "crates/tdns-resolver/src/health/encrypted.rs")
COMMANDS = {
    "technitiumdns-rs.s05-adaptive-health-regressions.v2": (
        (
            "controlled physical-peer adaptive regressions",
            ("cargo", "+1.99.1", "test", "--locked", "--offline", "-p", "tdns-resolver", "--test",
             "adaptive_forwarding", "--", "--test-threads=1"),
            PHYSICAL_TESTS,
            6,
        ),
        (
            "resolver health unit regressions",
            ("cargo", "+1.99.1", "test", "--locked", "--offline", "-p", "tdns-resolver", "--lib",
             "health::", "--", "--test-threads=1"),
            HEALTH_TESTS_V2,
            7,
        ),
    ),
    "technitiumdns-rs.s05-adaptive-health-regressions.v3": (
        (
            "controlled physical-peer adaptive regressions",
            ("cargo", "+1.99.1", "test", "--locked", "--offline", "--jobs", "2", "-p", "tdns-resolver", "--test",
             "adaptive_forwarding", "--", "--test-threads=1"),
            PHYSICAL_TESTS,
            6,
        ),
        (
            "resolver health unit regressions",
            ("cargo", "+1.99.1", "test", "--locked", "--offline", "--jobs", "2", "-p", "tdns-resolver", "--lib",
             "health::", "--", "--test-threads=1"),
            HEALTH_TESTS_V3,
            8,
        ),
    ),
}
# The two debug settings affect the built daemon even when the test names agree.
COMMANDS["technitiumdns-rs.s05-adaptive-health-regressions.v4"] = COMMANDS[
    "technitiumdns-rs.s05-adaptive-health-regressions.v3"
]
# The health:: filter also runs the target-mask boundary regression on MI-067 trees.
V5 = "technitiumdns-rs.s05-adaptive-health-regressions.v5"
PEERS, UNITS = COMMANDS["technitiumdns-rs.s05-adaptive-health-regressions.v4"]
COMMANDS[V5] = (PEERS, (UNITS[0], UNITS[1], HEALTH_TESTS_V5, len(HEALTH_TESTS_V5)))
SCOPE = (
    "Candidate regressions only. The caller-owned cancellation control uses AAAA so it does not cancel "
    "the detached shared unsigned-A worker. No pinned-original comparison or matched-load measurement was performed."
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
            "invalid SHA-256 digest")
    return value


def git_bytes(root, commit, path):
    try:
        return subprocess.check_output(["git", "show", f"{commit}:{path}"], cwd=root)
    except subprocess.CalledProcessError as error:
        raise ValueError(f"source input missing at pinned revision: {path}") from error


def verify(report, *, root=ROOT, require_current=False):
    """Check archived measurements at their origin, with a stricter candidate gate for the default CLI."""
    require(type(report) is dict and
            report.get("schema") in COMMANDS and
            report.get("case_ids") == ["S05-FAILURE-001", "S05-FORWARD-002"],
            "unsupported adaptive-health evidence")
    commands = COMMANDS[report["schema"]]
    commit = report.get("source_commit")
    require(isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit),
            "invalid source commit")
    subprocess.check_output(["git", "rev-parse", "--verify", f"{commit}^{{commit}}"], cwd=root)
    expected_runtime = {
        name: subprocess.check_output(["git", "rev-parse", f"{commit}:{name}"], cwd=root,
                                      text=True).strip()
        for name in ("crates", "vendor")
    }
    require(report.get("runtime_source") == expected_runtime, "runtime source tree differs")
    if require_current:
        validate_runtime_source({"schema": 1, "objects": objects(root, commit)}, root, commit)
    if require_current:
        require(report["schema"] == V5, "current adaptive-health evidence requires the complete health suite")
    inputs = INPUTS_V5 if report["schema"] == V5 else INPUTS
    expected_inputs = {
        path: hashlib.sha256(git_bytes(root, commit, path)).hexdigest() for path in inputs
    }
    require(report.get("input_sha256") == expected_inputs, "adaptive-health source digest differs")

    executions = report.get("executions")
    require(isinstance(executions, list) and len(executions) == len(commands),
            "adaptive-health execution count differs")
    environment = {"CARGO_INCREMENTAL": "0"}
    if report["schema"].endswith((".v4", ".v5")):
        environment["CARGO_PROFILE_DEV_DEBUG"] = "0"
    total = 0
    for row, (label, command, tests, passed) in zip(executions, commands, strict=True):
        require(type(row) is dict and row.get("label") == label and
                row.get("command") == list(command) and row.get("tests") == list(tests),
                f"{label}: command or case IDs differ")
        if report["schema"].endswith((".v3", ".v4", ".v5")):
            require(row.get("environment") == environment,
                    f"{label}: build environment differs")
        summary = row.get("summary")
        require(type(summary) is dict and summary.get("passed") == passed and
                summary.get("failed") == 0 and summary.get("ignored") == 0 and
                type(summary.get("elapsed_seconds")) in (int, float) and
                summary["elapsed_seconds"] > 0,
                f"{label}: result summary differs")
        digest(row.get("complete_run_log_sha256"))
        total += passed

    require(report.get("scope") == SCOPE and report.get("qualification_credit") == 0 and
            report.get("independent_review") == "pending",
            "adaptive-health evidence overstates its scope or review")
    sources = {
        INPUTS[1]: set(commands[0][2]),
        INPUTS[0]: {
            name.split("::")[-1] for name in commands[1][2]
            if name.startswith("health::adaptive::")
        },
        "crates/tdns-resolver/src/health/encrypted.rs": {
            name.split("::")[-1] for name in commands[1][2] if name.startswith("health::encrypted::")
        },
        "crates/tdns-resolver/src/health.rs": {
            name.split("::")[-1] for name in commands[1][2] if name.startswith("health::tests::")
        },
    }
    for path, names in sources.items():
        content = git_bytes(root, commit, path).decode("utf-8")
        require(all(name in content for name in names), f"{path}: reported test name is absent")
    return {
        "case_ids": report["case_ids"],
        "source_commit": commit,
        "regressions": total,
        "executions": len(executions),
        "qualification_credit": 0,
        "original_comparison": "not performed",
        "matched_load": "not performed",
        "independent_review": "pending",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="verify an explicit archive at its own commit")
    args = parser.parse_args()
    try:
        result = verify(json.loads((args.report or DEFAULT_REPORT).read_bytes()), require_current=args.report is None)
    except (OSError, UnicodeError, ValueError, TypeError, KeyError,
            subprocess.CalledProcessError) as error:
        parser.exit(2, f"Adaptive-health evidence rejected: {error}\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
