#!/usr/bin/env python3
"""Verify Q046 native-condition profiles against their unchanged source scope."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from compare_policy_lists import require
from runtime_source import (
    dirty_runtime_inputs, objects, runtime_changes, runtime_objects, same_runtime_source,
)


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/decision-coverage"))
import q046_native_quiescence_release as collector  # noqa: E402

REPORT = ROOT / "evidence/material-improvements/q046-native-quiescence-native-scope.json"
SCHEMA = "technitiumdns-rs.q046-native-quiescence-native-scope.v1"
BUILD_COMMIT = "2de1382bb7b7c3ee2ddad4f29f6da82678470399"
CANDIDATE_COMMIT = "1af5c9384cc80a5cb4468e338d78c607f01bf54d"
CAPTURE_RECORD = "evidence/material-improvements/q046-native-quiescence-release-2de1382.json"
BINARY = ".reference/q046-current-2de1382/target/release/tdnsd"
PROFILE_DIR = ".reference/q046-current-2de1382/profiles"
CHANGED_RUNTIME_PATHS = ("crates/tdnsd/src/main.rs",)
FIELDS = ("udp_sockets", "tcp_streams", "tcp_connecting")
CASE_STATES = {
    "zero": ("S01-RESOURCE-001-Q046-QUIESCENCE-ZERO", (0, 0, 0)),
    "udp_owner": ("S01-RESOURCE-001-Q046-QUIESCENCE-UDP_OWNER", (1, 0, 0)),
    "tcp_stream": ("S01-RESOURCE-001-Q046-QUIESCENCE-TCP_STREAM", (0, 1, 0)),
    "tcp_connecting": ("S01-RESOURCE-001-Q046-QUIESCENCE-TCP_CONNECTING", (0, 0, 1)),
}
EXPECTED_CONDITIONS = {
    "zero": ((3, 0), (3, 0), (3, 0)),
    "udp_owner": ((2, 1), (2, 0), (2, 0)),
    "tcp_stream": ((3, 0), (2, 1), (2, 0)),
    "tcp_connecting": ((3, 0), (3, 0), (2, 1)),
}
REVIEW_STATUS = "pending independent review"
COVERAGE_STATUS = "source-scoped native condition branches observed; no accepted MC/DC pairs"


def sha(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stable_source_projection(root: Path, commit: str) -> dict:
    values = runtime_objects(root, commit)
    values.pop("crates/tdnsd/src/main.rs", None)
    return values


def read_capture(root: Path) -> dict:
    return json.loads((root / CAPTURE_RECORD).read_bytes())


def build_manifest(root: Path = ROOT) -> dict:
    capture = read_capture(root)
    capture_commit = capture.get("source_commit")
    require(capture_commit == BUILD_COMMIT, "Q046 native-scope capture commit differs")
    require(capture.get("binary_sha256") == sha(root / BINARY),
            "Q046 native-scope release binary differs from its capture")
    require(capture.get("collector_sha256") == collector.captured_collector_sha(BUILD_COMMIT),
            "Q046 native-scope capture collector differs")
    require(capture.get("source_sha256", {}).get(collector.NATIVE_SOURCE.as_posix())
            == sha(root / collector.NATIVE_SOURCE),
            "Q046 native-scope implementation source changed")
    require(runtime_changes(root, BUILD_COMMIT, CANDIDATE_COMMIT) == list(CHANGED_RUNTIME_PATHS),
            "Q046 native-scope runtime changes exceed the recorded application entry point")
    require(stable_source_projection(root, BUILD_COMMIT)
            == stable_source_projection(root, CANDIDATE_COMMIT),
            "Q046 native-scope build inputs changed outside the application entry point")
    require(same_runtime_source(root, CANDIDATE_COMMIT, "HEAD"),
            "Q046 native-scope candidate runtime differs from HEAD")
    require(not dirty_runtime_inputs(root),
            "Q046 native-scope candidate has dirty runtime inputs")
    require(collector.sha(root / collector.NATIVE_SOURCE)
            == capture.get("source_sha256", {}).get(collector.NATIVE_SOURCE.as_posix()),
            "Q046 native-scope resolver source differs from the capture")

    source_lines = (root / collector.NATIVE_SOURCE).read_text().splitlines()
    source_line, columns = _native_locations(source_lines)
    cases = {}
    profiles = {}
    binary = root / BINARY
    profile_dir = root / PROFILE_DIR
    llvm = collector.llvm_tools()
    for name, (case_id, owner_state) in CASE_STATES.items():
        captured = capture["cases"].get(name)
        require(type(captured) is dict and captured.get("case_id") == case_id,
                f"{name}: native-scope case identity differs")
        state = captured.get("owner_state")
        require(type(state) is dict and tuple(state.get(field) for field in FIELDS) == owner_state,
                f"{name}: native-scope owner vector differs")
        sample = captured.get("sample")
        require(type(sample) is str and _sample_values(sample) == owner_state,
                f"{name}: native-scope sample differs from its owner vector")
        profile_name = captured.get("profile")
        require(type(profile_name) is str and Path(profile_name).name == profile_name,
                f"{name}: native-scope profile name is malformed")
        profile = profile_dir / profile_name
        require(sha(profile) == captured.get("profile_sha256"),
                f"{name}: native-scope raw profile differs")
        exported = collector.export_profile(binary, llvm, profile, profile_dir / "scratch")
        expected_profile = capture["profiles"][name]
        require(exported["export_sha256"] == expected_profile.get("llvm_export_sha256"),
                f"{name}: native-scope LLVM export differs")
        mapped = collector.mapped_quiescent(exported)
        require(mapped == expected_profile.get("quiescent"),
                f"{name}: native-scope compiled condition map differs")
        conditions = mapped.get("conditions")
        require(type(conditions) is list and len(conditions) == 3,
                f"{name}: native-scope condition inventory differs")
        require(tuple((row.get("true_count"), row.get("false_count")) for row in conditions)
                == EXPECTED_CONDITIONS[name],
                f"{name}: native-scope condition outcomes differ")
        require(mapped.get("source") == collector.NATIVE_SOURCE.as_posix()
                and mapped.get("line") == source_line
                and tuple(row.get("column") for row in conditions) == columns,
                f"{name}: native-scope conditions do not match current source locations")
        require(mapped.get("mcdc_records") == 0,
                f"{name}: native-scope capture claims tool-generated MC/DC records")
        cases[name] = {
            "case_id": case_id,
            "owner_state": dict(zip(FIELDS, owner_state, strict=True)),
            "sample": sample,
            "raw_profile_sha256": captured["profile_sha256"],
            "llvm_export_sha256": exported["export_sha256"],
        }
        profiles[name] = {
            "compiled_occurrence": mapped["compiled_occurrence"],
            "function_count": mapped["function_count"],
            "conditions": conditions,
            "mcdc_records": 0,
        }

    occurrences = {row["compiled_occurrence"] for row in profiles.values()}
    require(len(occurrences) == 1, "Q046 native-scope profiles map different occurrences")
    pairs = []
    for condition, target, held in (
        (1, "udp_owner", ["tcp_streams", "tcp_connecting"]),
        (2, "tcp_stream", ["udp_sockets", "tcp_connecting"]),
        (3, "tcp_connecting", ["udp_sockets", "tcp_streams"]),
    ):
        pairs.append({
            "condition": condition,
            "baseline": "zero",
            "non_quiescent": target,
            "owner_fields_held": held,
            "verdict": "candidate branch pair; independent review pending; no MC/DC credit",
        })

    return {
        "schema": SCHEMA,
        "case": "S01-RESOURCE-001-Q046-NATIVE-SNAPSHOT",
        "candidate_commit": CANDIDATE_COMMIT,
        "capture_commit": BUILD_COMMIT,
        "capture_record": CAPTURE_RECORD,
        "capture_record_sha256": sha(root / CAPTURE_RECORD),
        "capture_collector_sha256": capture["collector_sha256"],
        "configuration": capture["configuration"],
        "toolchain": capture["toolchain"],
        "build_flags": capture["flags"],
        "build_command": capture["build_command"],
        "binary_sha256": capture["binary_sha256"],
        "native_source_sha256": sha(root / collector.NATIVE_SOURCE),
        "runtime_changes": list(CHANGED_RUNTIME_PATHS),
        "source_scope": (
            "The compiled NativeSocketSnapshot::quiescent implementation and all other runtime build inputs are identical between capture and candidate commits. The sole intervening runtime change is tdnsd/src/main.rs. This record qualifies only the resolver method occurrence and does not claim a current integrated daemon build."
        ),
        "capture_build_provenance": (
            "The retained capture records instrumentation flags separately but omits their Cargo environment; replay verifies the binary and raw-profile mapping, not a fully reproducible build invocation."
        ),
        "compiled_occurrence": next(iter(occurrences)),
        "cases": cases,
        "profiles": profiles,
        "candidate_pairs": pairs,
        "limitations": [
            "Only the resolver NativeSocketSnapshot::quiescent occurrence is scoped by this continuity check.",
            "The capture binary predates the candidate only in tdnsd/src/main.rs; no current integrated daemon build is claimed.",
            "The retained 2de1382 capture records instrumentation flags separately but omits their Cargo environment; replay proves the binary and raw-profile mapping, not a fully reproducible build invocation.",
            "Candidate pairs remain pending independent review and receive no MC/DC credit.",
            "Other owner types, compiled occurrences, configurations and the complete S01 denominator remain open.",
        ],
        "review_status": REVIEW_STATUS,
        "coverage_status": COVERAGE_STATUS,
    }


def _native_locations(lines: list[str]) -> tuple[int, tuple[int, ...]]:
    expression = "self.udp_sockets == 0 && self.tcp_streams == 0 && self.tcp_connecting == 0"
    matches = [(index + 1, line) for index, line in enumerate(lines) if line.strip() == expression]
    require(len(matches) == 1, "Q046 native-scope expression is missing or ambiguous")
    line_number, line = matches[0]
    operands = ("self.udp_sockets == 0", "self.tcp_streams == 0", "self.tcp_connecting == 0")
    columns = tuple(line.find(operand) + 1 for operand in operands)
    require(all(column > 0 for column in columns), "Q046 native-scope condition columns are missing")
    return line_number, columns


def _sample_values(text: str) -> tuple[int, int, int]:
    tokens = text.split()
    require(tokens and tokens[0] == "native_socket_ownership",
            "Q046 native-scope sample record kind differs")
    fields = {}
    for token in tokens[1:]:
        key, separator, value = token.partition("=")
        require(separator == "=" and key not in fields, "Q046 native-scope sample is malformed")
        fields[key] = value
    require(fields.get("version") == "1" and fields.get("sampling") == "best_effort"
            and fields.get("scope") == "native_non_pool_udp_tcp"
            and fields.get("other_transports") == "unavailable",
            "Q046 native-scope sample fields differ")
    try:
        values = tuple(int(fields[field]) for field in FIELDS)
    except (KeyError, ValueError) as error:
        raise ValueError("Q046 native-scope sample counts are malformed") from error
    require(fields.get("quiescent") == str(values == (0, 0, 0)).lower(),
            "Q046 native-scope sample quiescence disagrees with counts")
    return values


def validate_manifest(record: object, root: Path = ROOT, *, replay: bool = True,
                      require_current: bool = True) -> dict:
    require(type(require_current) is bool, "Q046 native-scope runtime qualification mode differs")
    require(type(record) is dict and record.get("schema") == SCHEMA,
            "Q046 native-scope record identity differs")
    require(record.get("candidate_commit") == CANDIDATE_COMMIT
            and record.get("capture_commit") == BUILD_COMMIT,
            "Q046 native-scope source commits differ")
    require(runtime_changes(root, BUILD_COMMIT, CANDIDATE_COMMIT) == list(CHANGED_RUNTIME_PATHS)
            and record.get("runtime_changes") == list(CHANGED_RUNTIME_PATHS),
            "Q046 native-scope intervening runtime changes differ")
    require(stable_source_projection(root, BUILD_COMMIT)
            == stable_source_projection(root, CANDIDATE_COMMIT),
            "Q046 native-scope build input projection differs")
    require(not require_current or same_runtime_source(root, CANDIDATE_COMMIT, "HEAD"),
            "Q046 native-scope candidate runtime differs from HEAD")
    require(not require_current or not dirty_runtime_inputs(root),
            "Q046 native-scope candidate has dirty runtime inputs")
    capture_path = root / record.get("capture_record", "")
    require(record.get("capture_record") == CAPTURE_RECORD and capture_path.is_file()
            and sha(capture_path) == record.get("capture_record_sha256"),
            "Q046 native-scope capture record is missing or changed")
    capture = json.loads(capture_path.read_bytes())
    require(capture.get("source_commit") == BUILD_COMMIT
            and capture.get("binary_sha256") == record.get("binary_sha256")
            and capture.get("collector_sha256") == record.get("capture_collector_sha256"),
            "Q046 native-scope parent capture identity differs")
    require(capture.get("source_snapshot") == {"schema": 1, "objects": objects(root, BUILD_COMMIT)}
            and capture.get("runtime_tree") == objects(root, BUILD_COMMIT)["crates"],
            "Q046 native-scope parent source snapshot differs")
    require(capture.get("collector_sha256") == collector.captured_collector_sha(BUILD_COMMIT),
            "Q046 native-scope parent collector differs from its capture commit")
    require(record.get("capture_record_sha256") == sha(capture_path),
            "Q046 native-scope parent capture digest differs")
    require(type(record.get("binary_sha256")) is str
            and re.fullmatch(r"[0-9a-f]{64}", record["binary_sha256"]) is not None,
            "Q046 native-scope release binary digest is malformed")
    require(sha(root / collector.NATIVE_SOURCE) == record.get("native_source_sha256")
            == capture.get("source_sha256", {}).get(collector.NATIVE_SOURCE.as_posix()),
            "Q046 native-scope current method source differs")
    require(record.get("source_scope") == (
        "The compiled NativeSocketSnapshot::quiescent implementation and all other runtime build inputs are identical between capture and candidate commits. The sole intervening runtime change is tdnsd/src/main.rs. This record qualifies only the resolver method occurrence and does not claim a current integrated daemon build."
    ), "Q046 native-scope claim exceeds the recorded source boundary")
    require(record.get("configuration") == capture.get("configuration")
            and record.get("toolchain") == capture.get("toolchain")
            and record.get("build_flags") == capture.get("flags")
            and record.get("build_command") == capture.get("build_command"),
            "Q046 native-scope build identity differs")
    require(capture.get("compiler_environment") is None
            and capture.get("flags") == collector.FLAGS
            and capture.get("build_command") == list(collector.BUILD_COMMAND),
            "Q046 native-scope historical build provenance boundary differs")
    capture_occurrence = capture["profiles"]["zero"]["quiescent"]["compiled_occurrence"]
    require(record.get("compiled_occurrence") == capture_occurrence,
            "Q046 native-scope compiled occurrence differs")
    require(type(record.get("cases")) is dict and set(record["cases"]) == set(CASE_STATES)
            and type(record.get("profiles")) is dict and set(record["profiles"]) == set(CASE_STATES),
            "Q046 native-scope case or profile set differs")
    source_line, columns = _native_locations(
        (root / collector.NATIVE_SOURCE).read_text().splitlines(),
    )
    for name, (case_id, owner_state) in CASE_STATES.items():
        case = record["cases"][name]
        captured_case = capture["cases"][name]
        require(case == {
            "case_id": case_id,
            "owner_state": dict(zip(FIELDS, owner_state, strict=True)),
            "sample": captured_case["sample"],
            "raw_profile_sha256": captured_case["profile_sha256"],
            "llvm_export_sha256": capture["profiles"][name]["llvm_export_sha256"],
        }, f"{name}: Q046 native-scope case differs from the capture")
        profile = record["profiles"][name]
        mapped = capture["profiles"][name]["quiescent"]
        expected_conditions = [
            {"column": column, "true_count": counts[0], "false_count": counts[1], "kind": 4}
            for column, counts in zip(columns, EXPECTED_CONDITIONS[name], strict=True)
        ]
        require(profile == {
            "compiled_occurrence": capture_occurrence,
            "function_count": mapped["function_count"],
            "conditions": expected_conditions,
            "mcdc_records": 0,
        }, f"{name}: Q046 native-scope condition map differs")
        require(mapped.get("source") == collector.NATIVE_SOURCE.as_posix()
                and mapped.get("line") == source_line,
                f"{name}: Q046 native-scope map source location differs")
    expected_pairs = [
        {"condition": 1, "baseline": "zero", "non_quiescent": "udp_owner",
         "owner_fields_held": ["tcp_streams", "tcp_connecting"],
         "verdict": "candidate branch pair; independent review pending; no MC/DC credit"},
        {"condition": 2, "baseline": "zero", "non_quiescent": "tcp_stream",
         "owner_fields_held": ["udp_sockets", "tcp_connecting"],
         "verdict": "candidate branch pair; independent review pending; no MC/DC credit"},
        {"condition": 3, "baseline": "zero", "non_quiescent": "tcp_connecting",
         "owner_fields_held": ["udp_sockets", "tcp_streams"],
         "verdict": "candidate branch pair; independent review pending; no MC/DC credit"},
    ]
    require(record.get("candidate_pairs") == expected_pairs,
            "Q046 native-scope candidate pairs differ")
    require(record.get("review_status") == REVIEW_STATUS
            and record.get("coverage_status") == COVERAGE_STATUS,
            "Q046 native-scope review or coverage status overstates evidence")
    require(record.get("limitations") == [
        "Only the resolver NativeSocketSnapshot::quiescent occurrence is scoped by this continuity check.",
        "The capture binary predates the candidate only in tdnsd/src/main.rs; no current integrated daemon build is claimed.",
        "The retained 2de1382 capture records instrumentation flags separately but omits their Cargo environment; replay proves the binary and raw-profile mapping, not a fully reproducible build invocation.",
        "Candidate pairs remain pending independent review and receive no MC/DC credit.",
        "Other owner types, compiled occurrences, configurations and the complete S01 denominator remain open.",
    ], "Q046 native-scope limitations differ")
    if replay:
        expected = build_manifest(root)
        require(record == expected, "Q046 native-scope record differs from raw-profile replay")
    return {
        "candidate_commit": CANDIDATE_COMMIT,
        "capture_commit": BUILD_COMMIT,
        "runtime_changes": list(CHANGED_RUNTIME_PATHS),
        "compiled_occurrence": record["compiled_occurrence"],
        "ownership_cases": len(record["cases"]),
        "candidate_pairs": len(record["candidate_pairs"]),
        "mcdc_records": 0,
        "method_source_current": True,
        "integrated_daemon_build_current": False,
        "capture_build_provenance": (
            "binary and raw-profile replay verified; Cargo flag environment was not retained"
            if replay else
            "binary and raw-profile digests verified; replay was not performed; Cargo flag environment was not retained"
        ),
        "independent_review": REVIEW_STATUS,
    }


def verify(root: Path = ROOT, *, require_current: bool = True) -> dict:
    record = json.loads((root / REPORT.relative_to(ROOT)).read_bytes())
    return validate_manifest(record, root, replay=False, require_current=require_current)


def verify_replay(root: Path = ROOT) -> dict:
    record = json.loads((root / REPORT.relative_to(ROOT)).read_bytes())
    summary = validate_manifest(record, root, replay=False)
    expected = build_manifest(root)
    require(record == expected, "Q046 native-scope record differs from raw-profile replay")
    summary["capture_build_provenance"] = "binary and raw-profile replay verified; Cargo flag environment was not retained"
    summary["raw_profile_replay"] = "passed for four profiles against the captured release binary"
    return summary


def rejection_controls(record: dict, root: Path = ROOT, *, require_current: bool = True) -> list[str]:
    controls = (
        ("runtime scope", lambda value: value.__setitem__("runtime_changes", [])),
        ("method source", lambda value: value.__setitem__("native_source_sha256", "0" * 64)),
        ("owner case", lambda value: value["cases"]["udp_owner"]["owner_state"].__setitem__(
            "tcp_streams", 1)),
        ("condition counter", lambda value: value["profiles"]["udp_owner"]["conditions"][0].__setitem__(
            "false_count", 0)),
        ("review promotion", lambda value: value.__setitem__("coverage_status", "accepted MC/DC")),
    )
    rejected = []
    for name, mutate in controls:
        altered = copy.deepcopy(record)
        mutate(altered)
        try:
            validate_manifest(altered, root, replay=False, require_current=require_current)
        except (ValueError, KeyError, TypeError, subprocess.CalledProcessError):
            rejected.append(name)
        else:
            raise ValueError(f"Q046 native-scope negative control accepted: {name}")
    return rejected


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="write a scoped manifest after raw-profile replay")
    parser.add_argument("--replay", action="store_true", help="regenerate the LLVM exports from local raw profiles")
    args = parser.parse_args()
    if args.write:
        generated = build_manifest()
        REPORT.write_text(json.dumps(generated, indent=2) + "\n")
        summary = validate_manifest(generated, replay=False)
        summary["raw_profile_replay"] = "passed for four profiles against the captured release binary"
    elif args.replay:
        summary = verify_replay()
    else:
        summary = verify()
    summary["negative_controls_rejected"] = rejection_controls(
        json.loads(REPORT.read_bytes()),
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(f"Q046 native snapshot scope: {error}", file=sys.stderr)
        raise SystemExit(1)
