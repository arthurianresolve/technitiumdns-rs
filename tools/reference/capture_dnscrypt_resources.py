#!/usr/bin/env python3
"""Capture two isolated DNSCrypt ownership lifecycles on the locked MSRV."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from committed_sources import source_digests
from runtime_source import capture_runtime_source
from verify_dnscrypt_resources import (
    BUILD_ARGUMENTS,
    BUILD_SCHEMA,
    CAPTURE_CONTROLLER,
    CAPTURE_INPUTS,
    CASE,
    CLEAN_COMMAND,
    COMPILE_COMMAND,
    MANIFEST_SCHEMA,
    NAMESPACE_COMMAND,
    NAMESPACE_WRAPPER,
    RUN_ARGUMENTS,
    RUN_COMMAND,
    verify_capture_sources,
    verify as verify_candidate,
    verify_pair,
)


ROOT = Path(__file__).resolve().parents[2]
TEST_SOURCE = "crates/tdnsd/tests/dnscrypt_resources.rs"


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def run(command, *, environment, stdout=subprocess.PIPE):
    result = subprocess.run(
        command, cwd=ROOT, env=environment, stdout=stdout,
        stderr=subprocess.STDOUT, check=False,
    )
    if result.returncode:
        output = result.stdout if isinstance(result.stdout, bytes) else b""
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(map(str, command))}\n"
            f"{output.decode(errors='replace')[-12000:]}"
        )
    return result.stdout if isinstance(result.stdout, bytes) else b""


def compiled_artifact(
    log: bytes, *, target_name: str, kind: tuple[str, ...], executable_name: str,
) -> Path:
    matches = []
    for line in log.splitlines():
        try:
            message = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if message.get("reason") != "compiler-artifact":
            continue
        target = message.get("target", {})
        if target.get("name") == target_name and tuple(target.get("kind", ())) == kind:
            matches.append(message)
    if len(matches) != 1:
        raise ValueError(f"expected one compiled {target_name} artifact, got {len(matches)}")
    artifact = matches[0]
    if type(artifact.get("fresh")) is not bool or artifact["fresh"]:
        raise ValueError(f"{target_name} artifact was reused instead of freshly compiled")
    executable = artifact.get("executable")
    if type(executable) is not str:
        filenames = artifact.get("filenames")
        candidates = [name for name in filenames if type(name) is str
                      and Path(name).name == executable_name]
        if len(candidates) != 1:
            raise ValueError(f"{target_name} fresh executable path is missing or ambiguous")
        executable = candidates[0]
    path = Path(executable).resolve()
    if not path.is_file():
        raise ValueError(f"{target_name} compiled executable is missing")
    return path


def record_from_log(log: bytes) -> dict:
    prefix = b"Q046_DNSCRYPT_OWNERSHIP "
    records = []
    for line in log.splitlines():
        count = line.count(prefix)
        if count == 0:
            continue
        if count != 1:
            raise ValueError("DNSCrypt capture line contains duplicate record markers")
        record = json.loads(line.split(prefix, 1)[1])
        if type(record) is not dict:
            raise ValueError("DNSCrypt capture record is not an object")
        records.append(record)
    if len(records) != 1:
        raise ValueError(f"expected one DNSCrypt capture record, got {len(records)}")
    return records[0]


def verify_serialized_capture(folder: Path, records: list[dict], build: dict, manifest: dict) -> None:
    """Reject changes between captured values and the bundle written for verification."""
    expected_records = [(json.dumps(record, indent=2) + "\n").encode() for record in records]
    serialized_records = [(folder / name).read_bytes()
                          for name in ("candidate-a.json", "candidate-b.json")]
    if serialized_records != expected_records:
        raise ValueError("serialized DNSCrypt observations differ from captured records")
    if (folder / "build.json").read_bytes() != (json.dumps(build, indent=2) + "\n").encode():
        raise ValueError("serialized DNSCrypt build differs from captured metadata")
    if ((folder / "manifest.json").read_bytes()
            != (json.dumps(manifest, separators=(",", ":")) + "\n").encode()):
        raise ValueError("serialized DNSCrypt manifest differs from captured metadata")


def capture(args) -> dict:
    source_commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    target_dir = args.target_dir.resolve()
    raw_dir = ROOT / ".reference" / "dnscrypt-captures" / source_commit[:8] / args.output_dir.name
    if args.output_dir.exists():
        raise ValueError(f"output directory already exists: {args.output_dir}")
    committed_capture_inputs = source_digests(ROOT, source_commit, CAPTURE_INPUTS)
    current_capture_inputs = {
        path: sha((ROOT / path).read_bytes()) for path in CAPTURE_INPUTS
    }
    if current_capture_inputs != committed_capture_inputs:
        raise ValueError("capture controller or helper inputs must match the committed source")
    verify_capture_sources(committed_capture_inputs, current_capture_inputs)
    raw_dir.mkdir(parents=True, exist_ok=True)

    environment = os.environ.copy()
    environment.update({
        "CARGO_TARGET_DIR": str(target_dir),
        "CARGO_BUILD_JOBS": "1",
        "CARGO_INCREMENTAL": "0",
        "CARGO_PROFILE_DEV_DEBUG": "0",
        "CARGO_PROFILE_TEST_DEBUG": "0",
    })

    clean_log = run([
        "cargo", "+1.99.1", "clean", "--package", "tdnsd", "--profile", "test",
        "--target-dir", str(target_dir),
    ], environment=environment)
    compile_command = [
        sys.executable, "-B", "tools/run_workspace_tests.py", "--", *BUILD_ARGUMENTS,
    ]
    compiler_log = run(compile_command, environment=environment)
    verify_capture_sources(
        committed_capture_inputs,
        {path: sha((ROOT / path).read_bytes()) for path in CAPTURE_INPUTS},
    )
    (raw_dir / "compiler.log").write_bytes(compiler_log)
    daemon_binary = compiled_artifact(
        compiler_log, target_name="tdnsd", kind=("bin",), executable_name="tdnsd",
    )
    observer_binary = compiled_artifact(
        compiler_log, target_name="dnscrypt_resources", kind=("test",),
        executable_name="dnscrypt_resources",
    )
    daemon_sha256, observer_sha256 = sha(daemon_binary.read_bytes()), sha(observer_binary.read_bytes())

    records = []
    raw_log_hashes = {}
    for label in ("a", "b"):
        command = list(NAMESPACE_COMMAND)
        output = run(command, environment=environment)
        (raw_dir / f"{label}.log").write_bytes(output)
        record = record_from_log(output)
        records.append(record)
        raw_log_hashes[label] = sha(output)
        verify_capture_sources(
            committed_capture_inputs,
            {path: sha((ROOT / path).read_bytes()) for path in CAPTURE_INPUTS},
        )
    summary = verify_pair(records)
    (raw_dir / "clean.log").write_bytes(clean_log)

    rustc = subprocess.check_output(
        ["rustc", "+1.99.1", "-vV"], cwd=ROOT, env=environment, text=True
    )
    host = next(line.removeprefix("host: ") for line in rustc.splitlines()
                if line.startswith("host: "))
    build = {
        "schema": BUILD_SCHEMA,
        "source_commit": source_commit,
        "runtime_source": capture_runtime_source(ROOT, source_commit),
        "test_sources_sha256": source_digests(ROOT, source_commit, (TEST_SOURCE,)),
        "observer_source_sha256": {TEST_SOURCE: committed_capture_inputs[TEST_SOURCE]},
        "capture_inputs_sha256": committed_capture_inputs,
        "toolchain": "1.99.1",
        "rustc": rustc,
        "host": host,
        "features": ["dnscrypt"],
        "profile": "test-unoptimized-debug0-incremental0",
        "locked": True,
        "offline": True,
        "daemon_sha256": daemon_sha256,
        "observer_sha256": observer_sha256,
        "artifacts": {
            "daemon": {"target": "tdnsd", "kind": ["bin"], "fresh": False,
                       "sha256": daemon_sha256},
            "observer": {"target": "dnscrypt_resources", "kind": ["test"], "fresh": False,
                         "sha256": observer_sha256},
        },
        "compiler_log_sha256": sha(compiler_log),
        "clean_log_sha256": sha(clean_log),
        "clean_command": list(CLEAN_COMMAND),
        "physical_daemon_compilation": True,
        "physical_observer_compilation": True,
        "compile_command": list(COMPILE_COMMAND),
        "run_command": list(RUN_COMMAND),
        "namespace_command": list(NAMESPACE_COMMAND),
        "environment": {
            "TMPDIR": "/var/tmp",
            "CARGO_PROFILE_DEV_DEBUG": environment["CARGO_PROFILE_DEV_DEBUG"],
            "CARGO_PROFILE_TEST_DEBUG": environment["CARGO_PROFILE_TEST_DEBUG"],
            "CARGO_INCREMENTAL": environment["CARGO_INCREMENTAL"],
            "CARGO_BUILD_JOBS": environment["CARGO_BUILD_JOBS"],
        },
    }
    if any(record[key] != build[key] for record in records for key in (
        "daemon_sha256", "observer_sha256"
    )):
        raise ValueError("executed daemon or observer differs from the fresh Cargo artifacts")

    args.output_dir.mkdir(parents=True)
    for label, record in zip(("candidate-a.json", "candidate-b.json"), records, strict=True):
        (args.output_dir / label).write_text(json.dumps(record, indent=2) + "\n")
    (args.output_dir / "build.json").write_text(json.dumps(build, indent=2) + "\n")
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "case": CASE,
        "files": {
            name: sha((args.output_dir / name).read_bytes())
            for name in ("candidate-a.json", "candidate-b.json", "build.json")
        },
        "controller_sha256": sha(Path(__file__).read_bytes()),
        "namespace_wrapper_sha256": sha(NAMESPACE_WRAPPER.encode()),
        "raw_log_sha256": {
            **raw_log_hashes,
            "clean": sha(clean_log),
            "compile": sha(compiler_log),
        },
        "summary": summary,
        "original_counterparts": "not measured",
        "review_status": "pending independent review; no S01 acceptance or performance/structural-coverage credit",
    }
    (args.output_dir / "manifest.json").write_text(json.dumps(manifest, separators=(",", ":")) + "\n")
    verify_serialized_capture(args.output_dir, records, build, manifest)
    if verify_candidate(args.output_dir, candidate=True) != summary:
        raise ValueError("serialized DNSCrypt candidate differs from the captured observations")
    return {
        "source_commit": source_commit,
        "manifest_sha256": sha((args.output_dir / "manifest.json").read_bytes()),
        **summary,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(capture(args), indent=2))
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"DNSCrypt resource capture: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
