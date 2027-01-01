#!/usr/bin/env python3
"""Build and replay Q046 condition profiles in an instrumented integrated daemon."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/decision-coverage"))
sys.path.insert(0, str(ROOT / "tools/reference"))

import q046_native_quiescence_release as q046  # noqa: E402
from runtime_source import objects, same_runtime_source  # noqa: E402


TOOLCHAIN = "nightly-2026-11-09"
RUSTC_VERSION = "1.102.0-nightly"
CARGO_VERSION = "1.102.0-nightly"
MINIMUM_TARGET_FREE_BYTES = 1536 * 1024 * 1024
MINIMUM_TEMP_FREE_BYTES = 256 * 1024 * 1024
FLAGS = "-C instrument-coverage -Z coverage-options=condition"
BUILD_COMMAND = (
    "cargo", f"+{TOOLCHAIN}", "build", "--release", "--locked", "--offline",
    "-p", "tdnsd", "--bin", "tdnsd",
)
SCHEMA = "technitiumdns-rs.q046-integrated-condition-capture.v2"
NATIVE_SOURCE = q046.NATIVE_SOURCE
DAEMON_SOURCE = q046.DAEMON_SOURCE
REPORT = ROOT / "evidence/material-improvements/q046-native-quiescence-integrated.json"
TARGET_DIR = ROOT / ".reference/q046-native-quiescence-integrated/target"
PROFILE_DIR = ROOT / ".reference/q046-native-quiescence-integrated/profiles"
BINARY = TARGET_DIR / "release/tdnsd"
CASE_CONDITION_OUTCOMES = {
    "zero": ((True, False), (True, False), (True, False)),
    "udp_owner": ((True, True), (True, False), (True, False)),
    "tcp_stream": ((True, False), (True, True), (True, False)),
    "tcp_connecting": ((True, False), (True, False), (True, True)),
}
EXPECTED_PAIRS = [
    {
        "condition": index,
        "baseline": "zero",
        "non_quiescent": target,
        "owner_fields_held": [
            field for field in q046.REPORT_FIELDS
            if field != ("udp_sockets" if target == "udp_owner" else
                         "tcp_streams" if target == "tcp_stream" else
                         "tcp_connecting")
        ],
        "verdict": "candidate branch pair; independent review pending; no MC/DC credit",
    }
    for index, target in enumerate(("udp_owner", "tcp_stream", "tcp_connecting"), 1)
]
EXPECTED_LIMITATIONS = [
    "This integrated daemon build covers only its default-feature Linux x86_64 release configuration.",
    "Five profiles cover four owner states and one shutdown probe at one NativeSocketSnapshot::quiescent occurrence.",
    "LLVM emitted no MC/DC records; candidate pairs receive no accepted coverage credit.",
    "Other resource owners, targets, feature configurations and the complete S01 denominator remain open.",
]
FORBIDDEN_BUILD_OVERRIDES = (
    "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_TARGET", "CARGO_BUILD_RUSTFLAGS", "RUSTC", "RUSTDOC",
)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def require_condition_outcomes(case: str, conditions: list[dict]) -> None:
    """Require both outcomes only at the independently varied owner predicate."""
    expected = CASE_CONDITION_OUTCOMES[case]
    require(len(conditions) == len(expected),
            f"{case}: compiled quiescence condition count differs")
    observed = []
    counts = []
    for item in conditions:
        true_count = item.get("true_count")
        false_count = item.get("false_count")
        require(type(true_count) is int and true_count >= 0
                and type(false_count) is int and false_count >= 0,
                f"{case}: compiled quiescence counters are malformed")
        observed.append((true_count > 0, false_count > 0))
        counts.append((true_count, false_count))
    require(tuple(observed) == expected,
            f"{case}: compiled quiescence condition outcomes differ: {counts}")


def sha(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def cargo_config_digest() -> str | None:
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    config = cargo_home / "config.toml"
    if not config.is_file():
        config = cargo_home / "config"
    return sha(config) if config.is_file() else None


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def committed_collector_sha(commit: str) -> str:
    return committed_file_sha(commit, Path(__file__).resolve())


def committed_file_sha(commit: str, path: Path) -> str:
    relative = path.resolve().relative_to(ROOT).as_posix()
    source = subprocess.check_output(["git", "show", f"{commit}:{relative}"], cwd=ROOT)
    return hashlib.sha256(source).hexdigest()


def target_path(value: Path) -> Path:
    result = value if value.is_absolute() else ROOT / value
    result = result.resolve()
    require(result.is_relative_to((ROOT / ".reference").resolve()),
            "Q046 integrated coverage target must remain under ignored .reference")
    return result


def private_profile_path(value: Path) -> Path:
    result = value if value.is_absolute() else ROOT / value
    result = result.resolve()
    require(result.is_relative_to((ROOT / ".reference").resolve()),
            "Q046 raw profiles must remain under ignored .reference")
    return result


def evidence_report_path(value: Path) -> Path:
    result = value if value.is_absolute() else ROOT / value
    result = result.resolve()
    require(result.is_relative_to((ROOT / "evidence/material-improvements").resolve()),
            "Q046 normalized report must remain under evidence/material-improvements")
    return result


def capture(binary: Path, profile_dir: Path, output: Path, target_dir: Path) -> dict:
    q046.clean_runtime_source()
    for key in FORBIDDEN_BUILD_OVERRIDES:
        require(not os.environ.get(key), f"unsupported build environment override: {key}")
    require(not any(key.startswith("CARGO_PROFILE_") for key in os.environ),
            "CARGO_PROFILE_* overrides would make the release profile ambiguous")

    commit = git("rev-parse", "HEAD")
    require(re.fullmatch(r"[0-9a-f]{40}", commit) is not None, "source commit is malformed")
    require(same_runtime_source(ROOT, commit, "HEAD"), "runtime source differs from HEAD")
    require(committed_collector_sha(commit) == sha(Path(__file__).resolve()),
            "Q046 integrated capture tool must match its committed source revision")
    require(committed_file_sha(commit, Path(q046.__file__)) == sha(Path(q046.__file__).resolve()),
            "Q046 condition mapper must match its committed source revision")
    binary = binary.resolve()
    target_dir = target_dir.resolve()
    require(binary == (target_dir / "release/tdnsd").resolve(),
            "integrated daemon path does not match CARGO_TARGET_DIR")
    target_free = shutil.disk_usage(ROOT).free
    temp_free = shutil.disk_usage(tempfile.gettempdir()).free
    require(target_free >= MINIMUM_TARGET_FREE_BYTES,
            f"integrated Q046 build needs at least {MINIMUM_TARGET_FREE_BYTES} bytes "
            f"free on the workspace filesystem; found {target_free}")
    require(temp_free >= MINIMUM_TEMP_FREE_BYTES,
            f"integrated Q046 build needs at least {MINIMUM_TEMP_FREE_BYTES} bytes "
            f"free in the temporary filesystem; found {temp_free}")

    environment = dict(os.environ)
    environment["CARGO_TARGET_DIR"] = str(target_dir)
    environment["RUSTFLAGS"] = FLAGS
    environment.pop("CARGO_ENCODED_RUSTFLAGS", None)
    result = subprocess.run(
        list(BUILD_COMMAND), cwd=ROOT, env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
    )
    require(result.returncode == 0,
            "integrated condition-instrumented Cargo build failed with status "
            f"{result.returncode}; stdout tail={result.stdout[-3000:]!r}; "
            f"stderr tail={result.stderr[-3000:]!r}")
    require(binary.is_file(), "Cargo did not produce the integrated tdnsd binary")

    profile_dir.mkdir(parents=True, exist_ok=True)
    scratch = profile_dir / "scratch"
    scratch.mkdir(exist_ok=True)
    llvm = q046.llvm_tools()
    cases = {}
    profiles = {}
    for name in q046.CASE_FIELDS:
        row = q046.capture_case(name, binary, profile_dir, scratch)
        profile = profile_dir / row["profile"]
        exported = q046.export_profile(binary, llvm, profile, scratch)
        mapped = q046.mapped_quiescent(exported)
        require(mapped.get("mcdc_records") == 0,
                f"{name}: coverage tooling emitted unexpected native MC/DC records")
        if name in CASE_CONDITION_OUTCOMES:
            require_condition_outcomes(name, mapped.get("conditions", []))
        cases[name] = {
            "case_id": row["case_id"],
            "owner_state": row["owner_state"],
            "sample": row["sample"],
            "profile": row["profile"],
            "profile_sha256": row["profile_sha256"],
            "llvm_export_sha256": exported["export_sha256"],
        }
        profiles[name] = {
            "compiled_occurrence": mapped["compiled_occurrence"],
            "function_count": mapped["function_count"],
            "conditions": mapped["conditions"],
            "mcdc_records": mapped["mcdc_records"],
            "shutdown_sites": q046.mapped_shutdown(exported),
        }

    occurrences = {row["compiled_occurrence"] for row in profiles.values()}
    require(len(occurrences) == 1,
            "integrated profiles map NativeSocketSnapshot::quiescent to multiple occurrences")
    source_paths = (NATIVE_SOURCE.as_posix(), DAEMON_SOURCE.as_posix(), "Cargo.lock")
    record = {
        "schema": SCHEMA,
        "case": "S01-RESOURCE-001-Q046-INTEGRATED-NATIVE-QUIESCENCE",
        "source_commit": commit,
        "source_snapshot": {"schema": 1, "objects": objects(ROOT, commit)},
        "runtime_tree": objects(ROOT, commit)["crates"],
        "configuration": (
            "Linux x86_64; default-feature integrated tdnsd release; every compiled Rust crate "
            "receives LLVM condition instrumentation"
        ),
        "toolchain": subprocess.check_output(
            ["rustc", f"+{TOOLCHAIN}", "-Vv"], cwd=ROOT, text=True,
        ),
        "cargo_version": subprocess.check_output(
            ["cargo", f"+{TOOLCHAIN}", "-V"], cwd=ROOT, text=True,
        ).strip(),
        "flags": FLAGS,
        "build_command": list(BUILD_COMMAND),
        "compiler_environment": {
            "CARGO_TARGET_DIR": target_dir.relative_to(ROOT).as_posix(),
            "RUSTFLAGS": FLAGS,
            "TMPDIR": tempfile.gettempdir(),
            "cargo_config_sha256": cargo_config_digest(),
        },
        "build_source_root": ROOT.resolve().as_posix(),
        "profile_directory": profile_dir.relative_to(ROOT).as_posix(),
        "binary_sha256": sha(binary),
        "build_stdout_sha256": hashlib.sha256(result.stdout.encode()).hexdigest(),
        "build_stderr_sha256": hashlib.sha256(result.stderr.encode()).hexdigest(),
        "collector_sha256": sha(Path(__file__).resolve()),
        "condition_mapper_sha256": sha(Path(q046.__file__).resolve()),
        "source_sha256": {path: sha(ROOT / path) for path in source_paths},
        "compiled_occurrence": next(iter(occurrences)),
        "cases": cases,
        "profiles": profiles,
        "candidate_pairs": EXPECTED_PAIRS,
        "limitations": EXPECTED_LIMITATIONS,
        "review_status": "pending independent review",
        "coverage_status": "integrated source-scoped branch observations; no accepted MC/DC pairs",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2) + "\n")
    validate(record, binary, profile_dir)
    return record


def validate(record: dict, binary: Path, profile_dir: Path) -> None:
    require(record.get("schema") == SCHEMA, "integrated Q046 schema differs")
    build_source_root = record.get("build_source_root")
    require(type(build_source_root) is str and Path(build_source_root).is_absolute()
            and "," not in build_source_root,
            "integrated Q046 build source root is malformed")
    require(record.get("collector_sha256") == sha(Path(__file__).resolve()),
            "integrated Q046 collector changed")
    require(record.get("condition_mapper_sha256") == sha(Path(q046.__file__).resolve()),
            "integrated Q046 condition mapper changed")
    commit = record.get("source_commit")
    require(type(commit) is str and re.fullmatch(r"[0-9a-f]{40}", commit) is not None,
            "integrated Q046 source commit is malformed")
    require(record.get("source_snapshot") == {"schema": 1, "objects": objects(ROOT, commit)},
            "integrated Q046 source snapshot differs")
    require(record.get("runtime_tree") == objects(ROOT, commit)["crates"],
            "integrated Q046 runtime tree differs")
    require(same_runtime_source(ROOT, commit, "HEAD"),
            "integrated Q046 runtime source is no longer current")
    require(record["collector_sha256"] == committed_collector_sha(commit),
            "integrated Q046 collector differs from its capture commit")
    require(record["condition_mapper_sha256"]
            == committed_file_sha(commit, Path(q046.__file__).resolve()),
            "integrated Q046 condition mapper differs from its capture commit")
    q046.clean_runtime_source()
    require(sha(binary.resolve()) == record.get("binary_sha256"),
            "integrated Q046 binary digest differs")
    for path, digest in record.get("source_sha256", {}).items():
        require(sha(ROOT / path) == digest, f"integrated Q046 source input differs: {path}")
    require(record.get("flags") == FLAGS, "integrated Q046 instrumentation flags differ")
    require(record.get("build_command") == list(BUILD_COMMAND),
            "integrated Q046 build command differs")
    require(type(record.get("toolchain")) is str
            and record["toolchain"].startswith(f"rustc {RUSTC_VERSION} (")
            and "LLVM version:" in record["toolchain"],
            "integrated Q046 Rust toolchain identity differs")
    current_toolchain = subprocess.check_output(
        ["rustc", f"+{TOOLCHAIN}", "-Vv"], cwd=ROOT, text=True,
    )
    require(record["toolchain"] == current_toolchain,
            "integrated Q046 Rust toolchain changed since capture")
    require(type(record.get("cargo_version")) is str
            and record["cargo_version"].startswith(f"cargo {CARGO_VERSION} "),
            "integrated Q046 Cargo toolchain identity differs")
    current_cargo = subprocess.check_output(
        ["cargo", f"+{TOOLCHAIN}", "-V"], cwd=ROOT, text=True,
    ).strip()
    require(record["cargo_version"] == current_cargo,
            "integrated Q046 Cargo toolchain changed since capture")
    environment = record.get("compiler_environment")
    recorded_target = environment.get("CARGO_TARGET_DIR") if type(environment) is dict else None
    target_dir = (ROOT / recorded_target).resolve() if type(recorded_target) is str else Path("/")
    require(type(environment) is dict and environment.get("RUSTFLAGS") == FLAGS
            and environment.get("TMPDIR") == tempfile.gettempdir()
            and target_dir == binary.resolve().parents[1]
            and target_dir.is_relative_to((ROOT / ".reference").resolve())
            and environment.get("cargo_config_sha256") == cargo_config_digest(),
            "integrated Q046 compiler environment differs")
    require(record.get("profile_directory") == profile_dir.resolve().relative_to(ROOT).as_posix(),
            "integrated Q046 raw-profile directory differs")
    require(record.get("review_status") == "pending independent review"
            and record.get("coverage_status")
            == "integrated source-scoped branch observations; no accepted MC/DC pairs"
            and record.get("candidate_pairs") == EXPECTED_PAIRS
            and record.get("limitations") == EXPECTED_LIMITATIONS,
            "integrated Q046 record overstates review or coverage")
    require(type(record.get("build_stdout_sha256")) is str
            and re.fullmatch(r"[0-9a-f]{64}", record["build_stdout_sha256"]) is not None
            and type(record.get("build_stderr_sha256")) is str
            and re.fullmatch(r"[0-9a-f]{64}", record["build_stderr_sha256"]) is not None,
            "integrated Q046 Cargo output digests are malformed")
    expected_source_paths = {NATIVE_SOURCE.as_posix(), DAEMON_SOURCE.as_posix(), "Cargo.lock"}
    sources = record.get("source_sha256")
    require(type(sources) is dict and set(sources) == expected_source_paths
            and all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None
                    for value in sources.values()),
            "integrated Q046 source digest inventory differs")
    llvm = q046.llvm_tools()
    scratch = profile_dir / "scratch"
    require(set(record.get("cases", {})) == set(q046.CASE_FIELDS)
            and set(record.get("profiles", {})) == set(q046.CASE_FIELDS),
            "integrated Q046 case inventory differs")
    for name, row in record["cases"].items():
        expected = q046.CASE_FIELDS[name]
        require(type(row) is dict and type(row.get("owner_state")) is dict
                and type(row.get("sample")) is str and type(row.get("profile")) is str,
                f"{name}: integrated Q046 case record is malformed")
        expected_case_id = f"S01-RESOURCE-001-Q046-QUIESCENCE-{name.upper()}"
        require(row.get("case_id") == expected_case_id,
                f"{name}: integrated Q046 case identity differs")
        state = tuple(row["owner_state"][field] for field in q046.REPORT_FIELDS)
        require(state == expected, f"{name}: integrated Q046 owner state differs")
        require(q046.parse_resource(row.get("sample", "")) == expected,
                f"{name}: integrated Q046 owner sample differs")
        expected_map = record["profiles"][name]
        require(type(expected_map) is dict and type(expected_map.get("conditions")) is list
                and all(type(item) is dict for item in expected_map["conditions"]),
                f"{name}: integrated Q046 condition map is malformed")
        if name in CASE_CONDITION_OUTCOMES:
            require_condition_outcomes(name, expected_map.get("conditions", []))
        require(type(expected_map.get("mcdc_records")) is int
                and expected_map["mcdc_records"] == 0,
                f"{name}: integrated Q046 MC/DC record count differs")
        profile = (profile_dir / row["profile"]).resolve()
        require(profile.is_relative_to(profile_dir.resolve()) and sha(profile) == row["profile_sha256"],
                f"{name}: integrated Q046 raw profile is missing or changed")
        exported = q046.export_profile(
            binary.resolve(), llvm, profile, scratch, Path(build_source_root),
        )
        require(exported["export_sha256"] == row["llvm_export_sha256"],
                f"{name}: integrated Q046 LLVM export changed")
        mapped = q046.mapped_quiescent(exported, Path(build_source_root))
        require(mapped["compiled_occurrence"] == expected_map["compiled_occurrence"]
                and mapped["function_count"] == expected_map["function_count"]
                and mapped["conditions"] == expected_map["conditions"]
                and mapped["mcdc_records"] == 0
                and q046.mapped_shutdown(exported, Path(build_source_root))
                == expected_map["shutdown_sites"],
                f"{name}: integrated Q046 compiled mapping changed")
        if name in CASE_CONDITION_OUTCOMES:
            require_condition_outcomes(name, mapped["conditions"])
    occurrences = {row["compiled_occurrence"] for row in record["profiles"].values()}
    require(occurrences == {record.get("compiled_occurrence")},
            "integrated Q046 profiles do not map one compiled occurrence")


def rejection_controls(record: dict, binary: Path, profile_dir: Path) -> list[str]:
    controls = (
        ("binary digest", lambda value: value.__setitem__("binary_sha256", "0" * 64)),
        ("build source root", lambda value: value.__setitem__(
            "build_source_root", "/invalid,q046/source/root")),
        ("condition mapper digest", lambda value: value.__setitem__(
            "condition_mapper_sha256", "0" * 64)),
        ("instrumentation flags", lambda value: value["compiler_environment"].__setitem__(
            "RUSTFLAGS", "-C instrument-coverage")),
        ("owner state", lambda value: value["cases"]["udp_owner"]["owner_state"].__setitem__(
            "tcp_streams", 1)),
        ("condition counts", lambda value: value["profiles"]["udp_owner"]["conditions"][0].__setitem__(
            "false_count", 0)),
        ("function count", lambda value: value["profiles"]["zero"].__setitem__(
            "function_count", 99999999)),
        ("pair promotion", lambda value: value["candidate_pairs"][0].__setitem__(
            "verdict", "accepted MC/DC")),
        ("review promotion", lambda value: value.__setitem__("review_status", "approved")),
    )
    rejected = []
    for name, mutate in controls:
        altered = copy.deepcopy(record)
        mutate(altered)
        try:
            validate(altered, binary, profile_dir)
        except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
            rejected.append(name)
        else:
            raise ValueError(f"integrated Q046 verifier accepted negative control: {name}")
    return rejected


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=BINARY)
    parser.add_argument("--profile-dir", type=Path, default=PROFILE_DIR)
    parser.add_argument("--output", type=Path, default=REPORT)
    parser.add_argument("--target-dir", type=Path, default=TARGET_DIR)
    parser.add_argument("--replay", action="store_true",
                        help="replay the committed manifest against its local binary and profiles")
    args = parser.parse_args()
    binary = args.binary if args.binary.is_absolute() else ROOT / args.binary
    profile_dir = private_profile_path(args.profile_dir)
    output = evidence_report_path(args.output)
    target_dir = target_path(args.target_dir)
    if args.replay:
        record = json.loads(output.read_bytes())
        validate(record, binary, profile_dir)
        rejected = rejection_controls(record, binary, profile_dir)
        print(json.dumps({
            "source_commit": record["source_commit"],
            "compiled_occurrence": record["compiled_occurrence"],
            "profiles": len(record["profiles"]),
            "candidate_pairs": len(record["candidate_pairs"]),
            "integrated_daemon_build_current": same_runtime_source(
                ROOT, record["source_commit"], "HEAD"
            ),
            "mcdc_records": sum(
                row["mcdc_records"] for row in record["profiles"].values()
            ),
            "review_status": record["review_status"],
            "negative_controls_rejected": rejected,
        }, indent=2))
    else:
        record = capture(binary, profile_dir, output, target_dir)
        rejected = rejection_controls(record, binary, profile_dir)
        print(json.dumps({
            "source_commit": record["source_commit"],
            "binary_sha256": record["binary_sha256"],
            "compiled_occurrence": record["compiled_occurrence"],
            "profiles": len(record["profiles"]),
            "candidate_pairs": len(record["candidate_pairs"]),
            "mcdc_records": sum(row["mcdc_records"] for row in record["profiles"].values()),
            "review_status": record["review_status"],
            "negative_controls_rejected": rejected,
        }, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError) as error:
        print(f"Q046 integrated condition capture: {error}", file=sys.stderr)
        raise SystemExit(2)
