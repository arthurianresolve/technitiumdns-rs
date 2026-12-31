#!/usr/bin/env python3
"""Check retained Q046 compiled-map metadata without raw LLVM profiles.

This verifies the committed record's provenance and internal consistency. It
does not replay the instrumented binary or grant MC/DC or independent-review
credit.
"""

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
import verify_q046_shutdown_live as shutdown_record


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/decision-coverage"))
import q046_forwarder_shutdown as forwarder_shutdown  # noqa: E402

HISTORICAL_RECORD = ROOT / "evidence/material-improvements/q046-native-quiescence-release.json"
RECORD = ROOT / "evidence/material-improvements/q046-native-quiescence-release-b98191ba.json"
REPLAY_RECORD = ROOT / "evidence/material-improvements/q046-native-quiescence-replay-b98191ba.json"
FORWARDER_RECORD = ROOT / "evidence/material-improvements/q046-native-quiescence-forwarder-shutdown-a1be0a80.json"
FORWARDER_REPLAY_RECORD = ROOT / "evidence/material-improvements/q046-native-quiescence-forwarder-shutdown-replay-a1be0a80.json"
COLLECTOR_PATH = "tools/decision-coverage/q046_native_quiescence_release.py"
# Historical release capture predates the collector's first repository commit.
# Pin its exact recorded bytes while allowing later captures to use the current
# collector, whose digest is stored with each report.
ARCHIVED_COLLECTOR_SHA256 = "e7b891a674cc9107c5074db3504fb8a3750a6780f387d4ab1458bfd5439a8592"
NATIVE_SOURCE = "crates/tdns-resolver/src/native_sockets.rs"
DAEMON_SOURCE = "crates/tdnsd/src/main.rs"
SCHEMA = "technitiumdns-rs.q046-native-quiescence-release.v1"
SOURCE_EXPRESSION = (
    "self.udp_sockets == 0 && self.tcp_streams == 0 && self.tcp_connecting == 0"
)
FIELDS = ("udp_sockets", "tcp_streams", "tcp_connecting")
CASES = {
    "zero": ("S01-RESOURCE-001-Q046-QUIESCENCE-ZERO", (0, 0, 0)),
    "udp_owner": ("S01-RESOURCE-001-Q046-QUIESCENCE-UDP_OWNER", (1, 0, 0)),
    "tcp_stream": ("S01-RESOURCE-001-Q046-QUIESCENCE-TCP_STREAM", (0, 1, 0)),
    "tcp_connecting": ("S01-RESOURCE-001-Q046-QUIESCENCE-TCP_CONNECTING", (0, 0, 1)),
}
COMPILED_OCCURRENCES = {
    "1e97e134e7cd55457e67c5b39ca0b12026befa50": {
        "quiescent": "_RNvMNtCsdIJKoI42nIE_13tdns_resolver14native_socketsNtB2_20NativeSocketSnapshot9quiescent",
        "closure": "_RNCNCNvCs2rjIUAVAENJ_5tdnsd3run0s8_0B5_",
        "run": "_RNCNvCs2rjIUAVAENJ_5tdnsd3run0B3_",
    },
    "b98191ba72bf2453b83151f00a2beba480e647f9": {
        "quiescent": "_RNvMNtCs6qcjVi07Aoj_13tdns_resolver14native_socketsNtB2_20NativeSocketSnapshot9quiescent",
        "closure": "_RNCNCNvCs1SZHxkC3rWI_5tdnsd3run0s8_0B5_",
        "run": "_RNCNvCs1SZHxkC3rWI_5tdnsd3run0B3_",
    },
}
CONDITION_EXPRESSIONS = (
    "self.udp_sockets == 0",
    "self.tcp_streams == 0",
    "self.tcp_connecting == 0",
)
EXPECTED_CONDITIONS = {
    "zero": ((3, 0), (3, 0), (3, 0)),
    "udp_owner": ((2, 1), (2, 0), (2, 0)),
    "tcp_stream": ((3, 0), (2, 1), (2, 0)),
    "tcp_connecting": ((3, 0), (3, 0), (2, 1)),
}
EXPECTED_SHUTDOWN_BRANCHES = [
    ("closure", "!sample.quiescent()", 0, 1),
    ("closure", "!sample.upstream_sockets.quiescent()", 0, 1),
    ("run", "resources.as_ref().is_some_and(|monitor| {", 0, 1),
    ("run", "current_forwarder_monitor(&forwarder_resources)", 0, 1),
    ("run", "tokio::time::Instant::now() < until", 0, 0),
]
PAIR_VERDICT = "compiled branch outcomes observed; independent review pending; no MC/DC credit"
REVIEW_STATUS = "pending independent review"
COVERAGE_STATUS = "candidate compiled branch mapping; no accepted MC/DC pairs"
LIMITATIONS = [
    "The capture maps one Linux x86_64 default-feature optimized tdnsd occurrence only.",
    "The shutdown predicate is mapped in the same release binary; its measured profiles do not establish complete S01/S03 coverage.",
    "LLVM emitted no MC/DC records. Candidate branch pairs earn no accepted structural-coverage credit.",
    "Other platforms, feature configurations, transports, listener ingress and unmeasured cache residency remain outside this observation.",
]


def _git_bytes(root: Path, commit: str, path: str) -> bytes:
    return subprocess.check_output(
        ["git", "show", f"{commit}:{path}"], cwd=root, stderr=subprocess.PIPE,
    )


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _digest(value: object, label: str) -> str:
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
            f"{label} is not a SHA-256 digest")
    return value


def _strict_int(value: object, label: str, minimum: int = 0) -> int:
    require(type(value) is int and value >= minimum, f"{label} is not a valid integer")
    return value


def _parse_sample(line: object, label: str) -> tuple[int, int, int]:
    require(type(line) is str and line.startswith(
        "native_socket_ownership version=1 sampling=best_effort "
        "scope=native_non_pool_udp_tcp "), f"{label}: owner sample is malformed")
    fields = {}
    for token in line.split():
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        require(key not in fields, f"{label}: owner sample contains a duplicate field")
        fields[key] = value
    require(set(fields) == {
        "version", "sampling", "scope", *FIELDS, "quiescent", "other_transports",
    }, f"{label}: owner sample fields differ")
    try:
        values = tuple(int(fields[field]) for field in FIELDS)
    except (KeyError, ValueError) as error:
        raise ValueError(f"{label}: owner sample counts are malformed") from error
    require(all(value >= 0 for value in values), f"{label}: owner sample is negative")
    require(fields["quiescent"] == str(values == (0, 0, 0)).lower(),
            f"{label}: sample quiescence disagrees with owner counts")
    require(fields["other_transports"] == "unavailable",
            f"{label}: unsupported transport scope was changed")
    return values


def shutdown_span(lines: list[str]) -> tuple[int, int]:
    """Return the condition's inclusive source-line span from one source snapshot."""
    starts = [index for index, text in enumerate(lines)
              if text.strip() in {
                  "while {",
                  "while (resources.as_ref().is_some_and(|monitor| {",
              }]
    require(len(starts) == 1, "Q046 shutdown source location is missing or ambiguous")
    ends = [index for index in range(starts[0] + 1, len(lines))
            if "tokio::time::Instant::now() < until" in lines[index]]
    require(len(ends) == 1 and ends[0] > starts[0],
            "Q046 shutdown condition boundary is missing or ambiguous")
    return starts[0] + 1, ends[0] + 1


def native_quiescent_location(lines: list[str]) -> tuple[int, tuple[int, ...]]:
    """Resolve condition coordinates from the native snapshot in one source tree."""
    matches = [(index + 1, text) for index, text in enumerate(lines)
               if text.strip() == SOURCE_EXPRESSION]
    require(len(matches) == 1, "Q046 quiescence source expression is missing or ambiguous")
    line, text = matches[0]
    columns = tuple(text.find(expression) + 1 for expression in CONDITION_EXPRESSIONS)
    require(all(column > 0 for column in columns)
            and len(set(columns)) == len(CONDITION_EXPRESSIONS),
            "Q046 quiescence condition locations are missing or ambiguous")
    return line, columns


def expected_shutdown(lines: list[str]) -> dict[tuple[int, int], tuple[str, int, int]]:
    """Bind retained branch locations to the shutdown span in captured source."""
    start, end = shutdown_span(lines)
    rows = {}
    for group, expression, true_count, false_count in EXPECTED_SHUTDOWN_BRANCHES:
        locations = []
        for line_number in range(start, end + 1):
            column = lines[line_number - 1].find(expression)
            if column >= 0:
                locations.append((line_number, column + 1))
        require(len(locations) == 1,
                f"Q046 shutdown expression is missing or ambiguous: {expression}")
        line, column = locations[0]
        require((line, column) not in rows,
                f"Q046 shutdown locations collide: {expression}")
        rows[(line, column)] = (group, true_count, false_count)
    return rows


def validate_record(record: object, root: Path = ROOT) -> dict:
    """Validate the retained map's provenance, cases, counts and review limits."""
    require(type(record) is dict, "Q046 quiescence record is not an object")
    require(record.get("schema") == SCHEMA, "Q046 quiescence schema differs")
    require(record.get("case") == "S01-RESOURCE-001", "Q046 resource case differs")
    commit = record.get("source_commit")
    require(type(commit) is str and re.fullmatch(r"[0-9a-f]{40}", commit) is not None,
            "Q046 source commit is malformed")
    try:
        subprocess.run(["git", "cat-file", "-e", f"{commit}^{{commit}}"], cwd=root,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)
    except subprocess.CalledProcessError as error:
        raise ValueError("Q046 source commit is unavailable") from error
    snapshot = {"schema": 1, "objects": objects(root, commit)}
    require(record.get("source_snapshot") == snapshot,
            "Q046 source snapshot differs from its capture commit")
    require(record.get("runtime_tree") == snapshot["objects"]["crates"],
            "Q046 runtime tree differs from its capture commit")
    require(record.get("configuration") == (
        "Linux x86_64; default features; optimized release; isolated nightly condition instrumentation"
    ), "Q046 compiled-map configuration differs")
    require(record.get("flags") == "-C instrument-coverage -Z coverage-options=condition",
            "Q046 condition instrumentation flags differ")
    require(record.get("build_command") == [
        "cargo", "+nightly-2026-11-09", "build", "--release", "--locked", "--offline",
        "-p", "tdnsd", "--bin", "tdnsd",
    ], "Q046 release build command differs")
    require(commit in COMPILED_OCCURRENCES,
            "Q046 compiled map source commit is not registered")
    _digest(record.get("binary_sha256"), "Q046 instrumented binary digest")
    _digest(record.get("collector_sha256"), "Q046 collector digest")
    current_collector = root / COLLECTOR_PATH
    require(record["collector_sha256"] == ARCHIVED_COLLECTOR_SHA256
            or (current_collector.is_file()
                and _sha256(_git_bytes(root, commit, COLLECTOR_PATH))
                == record["collector_sha256"]),
            "Q046 collector differs from the retained capture")

    supplied_source_hashes = record.get("source_sha256")
    require(type(supplied_source_hashes) is dict
            and set(supplied_source_hashes) == {NATIVE_SOURCE, DAEMON_SOURCE, "Cargo.lock"},
            "Q046 source digest paths differ")
    for path in (NATIVE_SOURCE, DAEMON_SOURCE, "Cargo.lock"):
        digest = _digest(supplied_source_hashes[path], f"Q046 source digest for {path}")
        require(digest == _sha256(_git_bytes(root, commit, path)),
                f"Q046 source digest differs at capture commit: {path}")
    native_lines = _git_bytes(root, commit, NATIVE_SOURCE).decode().splitlines()
    native_line, condition_columns = native_quiescent_location(native_lines)
    shutdown_expectations = expected_shutdown(
        _git_bytes(root, commit, DAEMON_SOURCE).decode().splitlines())

    case_rows = record.get("cases")
    require(type(case_rows) is dict and set(case_rows) == set(CASES),
            "Q046 ownership case set differs")
    for name, (case_id, expected_state) in CASES.items():
        row = case_rows[name]
        require(type(row) is dict and row.get("case_id") == case_id,
                f"{name}: Q046 case ID differs")
        state = row.get("owner_state")
        require(type(state) is dict and set(state) == set(FIELDS),
                f"{name}: owner fields differ")
        actual_state = tuple(_strict_int(state[field], f"{name}.{field}") for field in FIELDS)
        require(actual_state == expected_state, f"{name}: owner state differs")
        require(_parse_sample(row.get("sample"), name) == expected_state,
                f"{name}: sample differs from owner state")
        profile = row.get("profile")
        require(type(profile) is str and Path(profile).name == profile
                and profile.startswith(f"{name}-") and profile.endswith(".profraw"),
                f"{name}: raw profile name is malformed")
        _digest(row.get("profile_sha256"), f"{name} raw profile digest")

    profiles = record.get("profiles")
    require(type(profiles) is dict and set(profiles) == set(CASES),
            "Q046 compiled profile set differs")
    occurrence_names = set()
    for name in CASES:
        row = profiles[name]
        require(type(row) is dict, f"{name}: compiled profile is malformed")
        _digest(row.get("llvm_export_sha256"), f"{name} LLVM export digest")
        mapped = row.get("quiescent")
        require(type(mapped) is dict and mapped.get("source") == NATIVE_SOURCE
                and _strict_int(mapped.get("line"), f"{name} quiescence line", 1) == native_line,
                f"{name}: quiescence source location differs")
        occurrence = mapped.get("compiled_occurrence")
        require(occurrence == COMPILED_OCCURRENCES[commit]["quiescent"],
                f"{name}: compiled native-socket quiescence occurrence differs")
        occurrence_names.add(occurrence)
        function_count = _strict_int(mapped.get("function_count"), f"{name} function count", 1)
        conditions = mapped.get("conditions")
        require(type(conditions) is list and len(conditions) == len(CONDITION_EXPRESSIONS),
                f"{name}: quiescence condition set is incomplete or duplicated")
        for index, (condition, column, (true_expected, false_expected)) in enumerate(
                zip(conditions, condition_columns, EXPECTED_CONDITIONS[name], strict=True)):
            label = f"{name} condition {index + 1}"
            require(type(condition) is dict
                    and _strict_int(condition.get("column"), f"{label} column", 1) == column
                    and _strict_int(condition.get("kind"), f"{label} kind") == 4,
                    f"{label}: compiled condition mapping differs")
            true_count = _strict_int(condition.get("true_count"), f"{label} true count")
            false_count = _strict_int(condition.get("false_count"), f"{label} false count")
            require((true_count, false_count) == (true_expected, false_expected),
                    f"{label}: retained branch counts differ")
            require(true_count + false_count <= function_count,
                    f"{label}: condition evaluations exceed function calls")
            if index:
                prior = conditions[index - 1]
                require(true_count + false_count
                        <= prior["true_count"] + prior["false_count"],
                        f"{label}: short-circuit evaluation count increases")
        require(_strict_int(mapped.get("mcdc_records"), f"{name} MC/DC records") == 0,
                f"{name}: unsupported native MC/DC credit was added")

        shutdown = row.get("shutdown")
        require(type(shutdown) is list and len(shutdown) == len(shutdown_expectations),
                f"{name}: shutdown mapping is incomplete")
        actual_shutdown = {}
        shutdown_symbols = {"closure": set(), "run": set()}
        for site in shutdown:
            require(type(site) is dict, f"{name}: shutdown branch is malformed")
            site_occurrence = site.get("compiled_occurrence")
            require(site_occurrence in {
                COMPILED_OCCURRENCES[commit]["closure"],
                COMPILED_OCCURRENCES[commit]["run"],
            },
                    f"{name}: shutdown compiled occurrence differs")
            line = _strict_int(site.get("line"), f"{name} shutdown line", 1)
            column = _strict_int(site.get("column"), f"{name} shutdown column", 1)
            location = (line, column)
            require(location not in actual_shutdown,
                    f"{name}: duplicate shutdown source occurrence")
            actual_shutdown[location] = (
                _strict_int(site.get("true_count"), f"{name} shutdown true count"),
                _strict_int(site.get("false_count"), f"{name} shutdown false count"),
            )
            expected_site = shutdown_expectations.get(location)
            require(expected_site is not None,
                    f"{name}: shutdown branch is outside the expected source map")
            group, true_expected, false_expected = expected_site
            require(site_occurrence == COMPILED_OCCURRENCES[commit][group],
                    f"{name}: shutdown branch compiled occurrence differs")
            require(actual_shutdown[location] == (true_expected, false_expected),
                    f"{name}: shutdown branch outcomes differ")
            shutdown_symbols[group].add(site_occurrence)
        require(set(actual_shutdown) == set(shutdown_expectations),
                f"{name}: shutdown branch inventory or outcomes differ")
        require(all(len(symbols) == 1 for symbols in shutdown_symbols.values())
                and shutdown_symbols["closure"].isdisjoint(shutdown_symbols["run"]),
                f"{name}: shutdown compiled closure and run occurrences differ")
    require(len(occurrence_names) == 1, "Q046 quiescence map has multiple compiled occurrences")

    pairs = record.get("candidate_pairs")
    expected_pairs = [
        (1, "zero", "udp_owner", ["tcp_streams", "tcp_connecting"]),
        (2, "zero", "tcp_stream", ["udp_sockets", "tcp_connecting"]),
        (3, "zero", "tcp_connecting", ["udp_sockets", "tcp_streams"]),
    ]
    require(type(pairs) is list and len(pairs) == len(expected_pairs),
            "Q046 candidate-pair inventory differs")
    for pair, (condition_index, baseline, target, held_fields) in zip(
            pairs, expected_pairs, strict=True):
        require(type(pair) is dict
                and _strict_int(pair.get("condition"), "candidate pair condition", 1) == condition_index
                and pair.get("baseline") == baseline and pair.get("non_quiescent") == target
                and pair.get("owner_fields_held") == held_fields and pair.get("verdict") == PAIR_VERDICT,
                f"Q046 condition {condition_index} candidate-pair definition differs")
        baseline_state = case_rows[baseline]["owner_state"]
        target_state = case_rows[target]["owner_state"]
        changed = [field for field in FIELDS if baseline_state[field] != target_state[field]]
        require(changed == [FIELDS[condition_index - 1]],
                f"Q046 condition {condition_index} pair changes unrelated owners")
        require([field for field in FIELDS if field not in changed] == held_fields,
                f"Q046 condition {condition_index} held owner fields differ")

    require(record.get("limitations") == LIMITATIONS, "Q046 limitations were changed")
    require(record.get("review_status") == REVIEW_STATUS,
            "Q046 pending independent-review status was changed")
    require(record.get("coverage_status") == COVERAGE_STATUS,
            "Q046 record claims accepted MC/DC coverage")
    return {
        "source_commit": commit,
        "compiled_occurrence": next(iter(occurrence_names)),
        "ownership_cases": len(CASES),
        "candidate_pairs": len(pairs),
        "shutdown_sites": len(shutdown_expectations),
        "mcdc_records": 0,
        "record_consistency": "verified",
        "runtime_source_current": same_runtime_source(root, commit, "HEAD"),
        "raw_profile_replay": "not checked by the offline record validator",
        "independent_review": REVIEW_STATUS,
    }


def validate_replay(replay: object, report: dict, report_path: Path) -> None:
    """Bind the retained replay summary to the source report and every profile."""
    require(type(replay) is dict, "Q046 raw-profile replay record is malformed")
    expected = {
        "schema": "technitiumdns-rs.q046-native-quiescence-replay.v1",
        "source_commit": report["source_commit"],
        "report": report_path.relative_to(ROOT).as_posix(),
        "report_sha256": _sha256(report_path.read_bytes()),
        "binary_sha256": report["binary_sha256"],
        "collector_sha256": report["collector_sha256"],
        "raw_profiles": {
            name: row["profile_sha256"] for name, row in report["cases"].items()
        },
        "llvm_exports": {
            name: row["llvm_export_sha256"] for name, row in report["profiles"].items()
        },
        "replay_result": {
            "status": "passed", "ownership_cases": len(CASES),
            "candidate_pairs": len(report["candidate_pairs"]), "mcdc_records": 0,
            "independent_review": "pending",
        },
        "scope": "matching optimized default-feature Linux x86_64 instrumented daemon and all four ignored raw profiles; exact LLVM exports regenerated",
    }
    require(replay == expected, "Q046 raw-profile replay record differs from its capture")


def verify(root: Path = ROOT) -> dict:
    """Validate the current shutdown map and preserve earlier native-map scope."""
    report_path = root / RECORD.relative_to(ROOT)
    record = json.loads(report_path.read_bytes())
    previous_summary = validate_record(record, root)
    replay_path = root / REPLAY_RECORD.relative_to(ROOT)
    replay = json.loads(replay_path.read_bytes())
    validate_replay(replay, record, report_path)
    current_summary = shutdown_record.verify(root)
    forwarder_report = json.loads((root / FORWARDER_RECORD.relative_to(ROOT)).read_bytes())
    forwarder_summary = forwarder_shutdown.validate_report(forwarder_report, root)
    forwarder_replay = json.loads((root / FORWARDER_REPLAY_RECORD.relative_to(ROOT)).read_bytes())
    forwarder_shutdown.validate_replay_manifest(
        forwarder_replay, forwarder_report, root / FORWARDER_RECORD.relative_to(ROOT), root,
    )
    archived = json.loads((root / HISTORICAL_RECORD.relative_to(ROOT)).read_bytes())
    archived_summary = validate_record(archived, root)
    controls = rejection_controls(record, root)
    return {
        **current_summary,
        "forwarder_shutdown": forwarder_summary,
        "previous_native_quiescence_source_commit": previous_summary["source_commit"],
        "previous_native_quiescence_runtime_source_current": previous_summary["runtime_source_current"],
        "previous_native_quiescence_record_consistency": previous_summary["record_consistency"],
        "previous_native_quiescence_replay": "passed for its recorded source; raw artifacts remain outside Git",
        "historical_source_commit": archived_summary["source_commit"],
        "historical_runtime_source_current": archived_summary["runtime_source_current"],
        "negative_controls_rejected": controls,
        "shutdown_negative_controls_rejected": (
            shutdown_record.rejection_controls(
                json.loads((root / shutdown_record.REPORT.relative_to(ROOT)).read_bytes()), root,
            )
            if (root / shutdown_record.REPORT.relative_to(ROOT)).is_file() else []
        ),
    }


def rejection_controls(record: dict, root: Path = ROOT) -> list[str]:
    """Prove common record corruptions fail the offline consistency checker."""
    mutations = (
        ("source provenance", lambda value: value.__setitem__("source_commit", "0" * 40)),
        ("case identity", lambda value: value["cases"]["udp_owner"].__setitem__(
            "case_id", CASES["tcp_stream"][0])),
        ("sample consistency", lambda value: value["cases"]["zero"].__setitem__(
            "sample", value["cases"]["zero"]["sample"].replace("quiescent=true", "quiescent=false"))),
        ("compiled counts", lambda value: value["profiles"]["udp_owner"]["quiescent"][
            "conditions"][0].__setitem__("false_count", 0)),
        ("condition mapping", lambda value: value["profiles"]["zero"]["quiescent"][
            "conditions"].pop()),
        ("candidate target", lambda value: value["candidate_pairs"][0].__setitem__(
            "non_quiescent", "tcp_stream")),
        ("unsupported coverage claim", lambda value: value.__setitem__(
            "coverage_status", "all native quiescence conditions accepted for MC/DC")),
        ("shutdown mapping", lambda value: value["profiles"]["zero"]["shutdown"].pop()),
    )
    rejected = []
    for label, mutate in mutations:
        altered = copy.deepcopy(record)
        mutate(altered)
        try:
            validate_record(altered, root)
        except (ValueError, KeyError, TypeError, subprocess.CalledProcessError):
            rejected.append(label)
        else:
            raise ValueError(f"Q046 negative control accepted: {label}")
    return rejected


if __name__ == "__main__":
    try:
        print(json.dumps(verify(), indent=2))
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(f"Q046 quiescence record: {error}", file=sys.stderr)
        raise SystemExit(1)
