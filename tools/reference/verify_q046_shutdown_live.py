#!/usr/bin/env python3
"""Validate the static Q046 daemon shutdown map and replay manifest."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from compare_policy_lists import require
from runtime_source import objects, same_runtime_source


ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "evidence/material-improvements/q046-native-quiescence-shutdown-live.json"
REPLAY = ROOT / "evidence/material-improvements/q046-native-quiescence-shutdown-replay.json"
COLLECTOR = "tools/decision-coverage/q046_native_quiescence_release.py"
DAEMON_SOURCE = "crates/tdnsd/src/main.rs"
SCHEMA = "technitiumdns-rs.q046-native-quiescence-shutdown.v2"
REPLAY_SCHEMA = "technitiumdns-rs.q046-native-quiescence-shutdown-replay.v2"
BUILD_COMMAND = [
    "cargo", "+1.99.1", "rustc", "--release", "--locked", "--offline",
    "--message-format=json", "-p", "tdnsd", "--bin", "tdnsd", "--",
    "-C", "instrument-coverage", "-Z", "coverage-options=condition",
]
EXPECTED_SITES = (
    ("!sample.quiescent()", "closure"),
    ("!sample.upstream_sockets.quiescent()", "closure"),
    ("while {", "settle"),
    ("native_resources_pending || forwarder_pending", "settle"),
    ("forwarder_pending", "settle"),
    ("tokio::time::Instant::now() < until", "settle"),
)
LIMITATIONS = [
    "This daemon-only build maps calls to NativeSocketSnapshot::quiescent, but does not instrument the dependency method's own conditions; missing branch entries are not measured zero outcomes.",
    "The map covers one Linux x86_64 default-feature optimized tdnsd occurrence only.",
    "The deadline false outcome and deadline expiry with a resource still active were not observed.",
    "Other platforms, feature configurations and daemon decisions remain outside this observation.",
    "LLVM emitted no accepted MC/DC evidence; independent review remains pending.",
]
REVIEW_STATUS = "pending independent review"
COVERAGE_STATUS = "live shutdown branches observed; no accepted MC/DC pairs"


def _git_bytes(root: Path, commit: str, path: str) -> bytes:
    return subprocess.check_output(
        ["git", "show", f"{commit}:{path}"], cwd=root, stderr=subprocess.PIPE,
    )


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _digest(value: object, label: str) -> str:
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
            f"{label} is not a SHA-256 digest")
    return value


def _strict_int(value: object, label: str, minimum: int = 0) -> int:
    require(type(value) is int and value >= minimum, f"{label} is not an integer >= {minimum}")
    return value


def _state(value: object, expected: dict[str, int], label: str) -> dict:
    require(type(value) is dict and set(value) == set(expected), f"{label} fields differ")
    for field in expected:
        _strict_int(value[field], f"{label} {field}")
    require(value == expected, f"{label} differs")
    return value


def _sample(text: object, state: dict[str, int], quiescent: bool, label: str) -> None:
    require(type(text) is str, f"{label} is malformed")
    tokens = text.split()
    require(tokens and tokens[0] == "native_socket_ownership",
            f"{label} record kind differs")
    fields = {}
    for token in tokens[1:]:
        key, separator, value = token.partition("=")
        require(separator == "=" and key and key not in fields,
                f"{label} has a malformed or duplicate field")
        fields[key] = value
    expected = {
        "version": "1",
        "sampling": "best_effort",
        "scope": "native_non_pool_udp_tcp",
        **{field: str(value) for field, value in state.items()},
        "quiescent": str(quiescent).lower(),
        "other_transports": "unavailable",
    }
    require(fields == expected, f"{label} fields or values differ")


def _source_sites(lines: list[str]) -> dict[tuple[int, int], tuple[str, str]]:
    starts = [index for index, line in enumerate(lines)
              if line.strip() == "while {"]
    require(len(starts) == 1, "Q046 shutdown source boundary is missing or ambiguous")
    ends = [index for index in range(starts[0] + 1, len(lines))
            if "tokio::time::Instant::now() < until" in lines[index]]
    require(len(ends) == 1, "Q046 shutdown condition end is missing or ambiguous")
    sites = {}
    for expression, group in EXPECTED_SITES:
        matches = []
        for line_number in range(starts[0], ends[0] + 2):
            line = lines[line_number - 1]
            if expression == "while {":
                column = line.find("{") if line.strip() == expression else -1
            elif expression == "forwarder_pending":
                column = (
                    line.rfind(expression)
                    if "native_resources_pending || forwarder_pending" in line
                    else -1
                )
            else:
                column = line.find(expression)
            if column >= 0:
                matches.append((line_number, column + 1))
        require(len(matches) == 1, f"Q046 shutdown expression is missing or ambiguous: {expression}")
        location = matches[0]
        require(location not in sites, f"Q046 shutdown source coordinates collide: {expression}")
        sites[location] = expression, group
    return sites


def validate_report(report: object, root: Path = ROOT) -> dict:
    require(type(report) is dict, "Q046 live-shutdown report is malformed")
    require(report.get("schema") == SCHEMA, "Q046 live-shutdown schema differs")
    commit = report.get("source_commit")
    require(type(commit) is str and re.fullmatch(r"[0-9a-f]{40}", commit) is not None,
            "Q046 live-shutdown source commit is malformed")
    try:
        subprocess.run(["git", "cat-file", "-e", f"{commit}^{{commit}}"], cwd=root,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)
    except subprocess.CalledProcessError as error:
        raise ValueError("Q046 live-shutdown capture commit is unavailable") from error
    snapshot = {"schema": 1, "objects": objects(root, commit)}
    require(report.get("source_snapshot") == snapshot,
            "Q046 live-shutdown source snapshot differs from its capture commit")
    require(report.get("runtime_tree") == snapshot["objects"]["crates"],
            "Q046 live-shutdown runtime tree differs")
    require(same_runtime_source(root, commit, "HEAD"),
            "Q046 live-shutdown runtime source is stale")
    require(report.get("case") == "S01-RESOURCE-001-Q046-SHUTDOWN-QUIESCENCE",
            "Q046 live-shutdown case identity differs")
    require(report.get("configuration") == (
        "Linux x86_64; default features; optimized tdnsd target; daemon-only condition instrumentation"
    ), "Q046 live-shutdown configuration differs")
    toolchain = report.get("toolchain")
    require(type(toolchain) is str and toolchain.startswith("rustc 1.99.1 ")
            and "LLVM version: 23.1.1" in toolchain,
            "Q046 live-shutdown toolchain differs")
    require(report.get("compiler_environment") == {"RUSTC_BOOTSTRAP": "1"},
            "Q046 live-shutdown compiler environment differs")
    require(report.get("flags") == "-C instrument-coverage -Z coverage-options=condition",
            "Q046 live-shutdown flags differ")
    require(report.get("build_command") == BUILD_COMMAND,
            "Q046 live-shutdown build command differs")
    _digest(report.get("binary_sha256"), "Q046 live-shutdown binary digest")
    _digest(report.get("collector_sha256"), "Q046 live-shutdown collector digest")
    require(report["collector_sha256"] == _sha(_git_bytes(root, commit, COLLECTOR)),
            "Q046 live-shutdown collector differs from its capture commit")

    source_hashes = report.get("source_sha256")
    require(type(source_hashes) is dict and set(source_hashes) == {DAEMON_SOURCE, "Cargo.lock"},
            "Q046 live-shutdown source paths differ")
    for path, digest in source_hashes.items():
        require(_digest(digest, f"Q046 source digest for {path}")
                == _sha(_git_bytes(root, commit, path)),
                f"Q046 live-shutdown source digest differs: {path}")
    receipt = report.get("build_receipt")
    require(type(receipt) is dict and set(receipt) == {"path", "sha256"},
            "Q046 build receipt reference differs")
    receipt_path = receipt.get("path")
    require(type(receipt_path) is str and not Path(receipt_path).is_absolute()
            and ".." not in Path(receipt_path).parts and receipt_path.startswith(".reference/"),
            "Q046 build receipt path is malformed")
    resolved_receipt = (root / receipt_path).resolve()
    require(resolved_receipt.is_relative_to(root.resolve()),
            "Q046 build receipt resolves outside the repository")
    receipt_digest = _digest(receipt.get("sha256"), "Q046 build receipt digest")

    case = report.get("case_observation")
    require(type(case) is dict
            and case.get("case_id") == "S01-RESOURCE-001-Q046-QUIESCENCE-SHUTDOWN_TCP_CONNECTING",
            "Q046 live-shutdown case ID differs")
    before = _state(case.get("owner_state"),
                    {"udp_sockets": 0, "tcp_streams": 0, "tcp_connecting": 1},
                    "Q046 live-shutdown pre-signal owner state")
    _sample(case.get("sample"), before, False, "Q046 live-shutdown pre-signal sample")
    final = _state(case.get("shutdown_state"),
                   {"udp_sockets": 0, "tcp_streams": 0, "tcp_connecting": 0},
                   "Q046 live-shutdown final native-socket state")
    _sample(case.get("shutdown_sample"), final, True, "Q046 live-shutdown final sample")
    profile_name = case.get("profile")
    require(type(profile_name) is str and Path(profile_name).name == profile_name
            and profile_name.startswith("shutdown_tcp_connecting-")
            and profile_name.endswith(".profraw"),
            "Q046 live-shutdown profile name is malformed")
    profile_digest = _digest(case.get("profile_sha256"), "Q046 raw profile digest")
    export_digest = _digest(report.get("llvm_export_sha256"), "Q046 LLVM export digest")

    source_lines = _git_bytes(root, commit, DAEMON_SOURCE).decode().splitlines()
    expected_sites = _source_sites(source_lines)
    rows = report.get("shutdown")
    require(type(rows) is list and len(rows) == len(expected_sites),
            "Q046 live-shutdown compiled site inventory differs")
    actual = {}
    group_symbols = {"closure": set(), "settle": set()}
    for row in rows:
        require(type(row) is dict, "Q046 live-shutdown compiled site is malformed")
        line = _strict_int(row.get("line"), "Q046 compiled line", 1)
        column = _strict_int(row.get("column"), "Q046 compiled column", 1)
        location = (line, column)
        require(location not in actual and location in expected_sites,
                "Q046 live-shutdown compiled site is unexpected or duplicated")
        expression, group = expected_sites[location]
        symbol = row.get("compiled_occurrence")
        require(type(symbol) is str and symbol, f"Q046 compiled occurrence is malformed for {expression}")
        true_count = _strict_int(row.get("true_count"), f"Q046 {expression} true count")
        false_count = _strict_int(row.get("false_count"), f"Q046 {expression} false count")
        group_symbols[group].add(symbol)
        actual[location] = (row, true_count, false_count)
    require(set(actual) == set(expected_sites), "Q046 live-shutdown compiled map is incomplete")
    require(all(len(symbols) == 1 for symbols in group_symbols.values())
            and group_symbols["closure"].isdisjoint(group_symbols["settle"]),
            "Q046 live-shutdown compiled closure and settle occurrences differ")

    def counts_for(expression: str) -> tuple[int, int]:
        location = next(location for location, (candidate, _) in expected_sites.items()
                        if candidate == expression)
        _, true_count, false_count = actual[location]
        return true_count, false_count

    resource_true, resource_false = counts_for("!sample.quiescent()")
    upstream_true, upstream_false = counts_for("!sample.upstream_sockets.quiescent()")
    forwarder_true, forwarder_false = counts_for("forwarder_pending")
    deadline_true, deadline_false = counts_for("tokio::time::Instant::now() < until")
    require(resource_true > 0 and resource_false > 0,
            "Q046 live shutdown did not observe both resolver-work outcomes")
    require(upstream_true > 0 and upstream_false > 0,
            "Q046 live shutdown did not observe both upstream-socket outcomes")
    require(deadline_true > 0,
            "Q046 live shutdown did not observe its live settling deadline")
    probe = report.get("shutdown_probe")
    require(type(probe) is dict, "Q046 live-shutdown probe summary is malformed")
    for field in (
        "resource_pending_true_count", "resource_pending_false_count",
        "upstream_socket_pending_true_count", "upstream_socket_pending_false_count",
        "forwarder_pending_true_count", "forwarder_pending_false_count",
        "settling_deadline_true_count", "settling_deadline_false_count",
    ):
        _strict_int(probe.get(field), f"Q046 live-shutdown {field}")
    require(type(probe) is dict and probe == {
        "tcp_connecting_observed_before_signal": True,
        "final_native_socket_state": final,
        "resource_pending_true_count": resource_true,
        "resource_pending_false_count": resource_false,
        "upstream_socket_pending_true_count": upstream_true,
        "upstream_socket_pending_false_count": upstream_false,
        "forwarder_pending_true_count": forwarder_true,
        "forwarder_pending_false_count": forwarder_false,
        "settling_deadline_true_count": deadline_true,
        "settling_deadline_false_count": deadline_false,
    }, "Q046 live-shutdown probe summary differs")
    require(type(probe.get("tcp_connecting_observed_before_signal")) is bool,
            "Q046 live-shutdown signal observation is not boolean")
    require(report.get("limitations") == LIMITATIONS,
            "Q046 live-shutdown limitations differ")
    require(report.get("review_status") == REVIEW_STATUS,
            "Q046 live-shutdown review status differs")
    require(report.get("coverage_status") == COVERAGE_STATUS,
            "Q046 live-shutdown record overstates coverage")
    return {
        "source_commit": commit,
        "compiled_occurrences": sorted(set().union(*group_symbols.values())),
        "shutdown_sites": len(rows),
        "resource_pending_true_count": resource_true,
        "resource_pending_false_count": resource_false,
        "upstream_socket_pending_true_count": upstream_true,
        "upstream_socket_pending_false_count": upstream_false,
        "forwarder_pending_true_count": forwarder_true,
        "forwarder_pending_false_count": forwarder_false,
        "settling_deadline_true_count": deadline_true,
        "settling_deadline_false_count": deadline_false,
        "settling_deadline_false_count": deadline_false,
        "raw_profile_sha256": profile_digest,
        "llvm_export_sha256": export_digest,
        "build_receipt_sha256": receipt_digest,
        "runtime_source_current": True,
        "independent_review": REVIEW_STATUS,
        "record_consistency": "verified",
    }


def validate_replay(replay: object, report: dict, report_path: Path) -> None:
    require(type(replay) is dict, "Q046 live-shutdown replay manifest is malformed")
    expected = {
        "schema": REPLAY_SCHEMA,
        "source_commit": report["source_commit"],
        "report": report_path.relative_to(ROOT).as_posix(),
        "report_sha256": _sha(report_path.read_bytes()),
        "binary_sha256": report["binary_sha256"],
        "collector_sha256": report["collector_sha256"],
        "build_receipt_sha256": report["build_receipt"]["sha256"],
        "raw_profiles": {
            "shutdown_tcp_connecting": report["case_observation"]["profile_sha256"],
        },
        "llvm_exports": {
            "shutdown_tcp_connecting": report["llvm_export_sha256"],
        },
        "replay_result": {
            "status": "passed",
            "shutdown_sites": len(report["shutdown"]),
            "resource_pending_true_count": report["shutdown_probe"]["resource_pending_true_count"],
            "resource_pending_false_count": report["shutdown_probe"]["resource_pending_false_count"],
            "upstream_socket_pending_true_count": report["shutdown_probe"]["upstream_socket_pending_true_count"],
            "upstream_socket_pending_false_count": report["shutdown_probe"]["upstream_socket_pending_false_count"],
            "settling_deadline_true_count": report["shutdown_probe"]["settling_deadline_true_count"],
            "settling_deadline_false_count": report["shutdown_probe"]["settling_deadline_false_count"],
            "independent_review": "pending",
        },
        "scope": (
            "matching optimized default-feature Linux x86_64 Rust 1.99.1 daemon-only "
            "condition-instrumented tdnsd binary, build receipt and ignored raw profile; "
            "the internal NativeSocketSnapshot conjunction remains outside this compiled map"
        ),
    }
    require(replay == expected, "Q046 live-shutdown replay manifest differs")


def verify(root: Path = ROOT) -> dict:
    report_path = root / REPORT.relative_to(ROOT)
    if not report_path.is_file():
        return {
            "capture_status": "pending final-source build and live capture",
            "runtime_source_current": False,
            "record_consistency": "pending capture",
            "raw_profile_replay": "not available; no current-source profile was captured",
        }
    report = json.loads(report_path.read_bytes())
    summary = validate_report(report, root)
    replay_path = root / REPLAY.relative_to(ROOT)
    validate_replay(json.loads(replay_path.read_bytes()), report, report_path)
    return {
        **summary,
        "offline_manifest_validation": "passed; this checker does not access the ignored raw profile",
        "raw_profile_replay": "not executed by the offline manifest checker",
    }


def rejection_controls(report: dict, root: Path = ROOT) -> list[str]:
    controls = (
        ("owner state", lambda value: value["case_observation"]["owner_state"].__setitem__(
            "tcp_connecting", 0)),
        ("boolean counter", lambda value: value["shutdown"][0].__setitem__("true_count", True)),
        ("sample ambiguity", lambda value: value["case_observation"].__setitem__(
            "sample", value["case_observation"]["sample"] + " udp_sockets=0")),
        ("compiled occurrence", lambda value: value["shutdown"][0].__setitem__(
            "compiled_occurrence", "forged")),
        ("live deadline", lambda value: value["shutdown_probe"].__setitem__(
            "settling_deadline_true_count", 0)),
        ("coverage status", lambda value: value.__setitem__(
            "coverage_status", "all daemon shutdown decisions accepted for MC/DC")),
    )
    rejected = []
    for label, mutate in controls:
        altered = copy.deepcopy(report)
        mutate(altered)
        try:
            validate_report(altered, root)
        except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
            rejected.append(label)
        else:
            raise ValueError(f"Q046 live-shutdown negative control accepted: {label}")
    return rejected


if __name__ == "__main__":
    try:
        summary = verify()
        controls = (rejection_controls(json.loads(REPORT.read_bytes()))
                    if REPORT.is_file() else [])
        print(json.dumps({**summary, "negative_controls_rejected": controls}, indent=2))
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(f"Q046 live-shutdown record: {error}", file=sys.stderr)
        raise SystemExit(1)
