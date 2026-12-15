#!/usr/bin/env python3
"""Measure the actual recursion refusal guard in a separate nightly build."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "crates/tdns-engine/src/lib.rs"
TEST = ROOT / "crates/tdns-engine/tests/dispatch.rs"
TOOLCHAIN = "nightly-2026-11-09"
CASES = (
    ("S03-RECURSE-001", "q009_001_rd_and_permission_enter_the_resolver", "F", "F", False),
    ("S03-RECURSE-002", "q009_002_permission_without_rd_refuses", "T", "-", True),
    ("S03-RECURSE-003", "q009_003_rd_without_permission_refuses", "F", "T", True),
    ("S03-RECURSE-004", "q009_004_no_rd_or_permission_refuses", "T", "-", True),
)
BRANCH_VALUES = {(1, 0): "T", (0, 1): "F", (0, 0): "-"}


def run(*args, env=None):
    return subprocess.check_output(args, cwd=ROOT, env=env, text=True)


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def json_lines(text):
    return [json.loads(line) for line in text.splitlines()]


def read_guard(report, line, if_line):
    measurements = []
    for item in report["data"]:
        for fn in item["functions"]:
            if not fn["count"] or "5route" not in fn["name"]:
                continue
            branches = [b for b in fn["branches"] if b[0] == line and Path(fn["filenames"][b[6]]) == SOURCE]
            if not branches:
                continue
            refusal = [r for r in fn["regions"] if r[0] == line + 1 and Path(fn["filenames"][r[5]]) == SOURCE]
            measurements.append((fn, branches, refusal))
    if len(measurements) != 1:
        raise ValueError(f"expected exactly one attributed instantiation, found {len(measurements)}")
    fn, branches, refusal = measurements[0]
    columns = [if_line.index("!query") + 1, if_line.index("!allowed") + 1]
    if fn["count"] != 1 or [b[1] for b in branches] != columns or len(refusal) != 1:
        raise ValueError("the recursion guard source mapping is ambiguous")
    if refusal[0][4] not in (0, 1):
        raise ValueError("refusal body ran more than once")
    counts = [list(branch[4:6]) for branch in branches]
    if tuple(counts[0]) not in {(1, 0), (0, 1)} or (counts[1] == [0, 0]) != (counts[0] == [1, 0]):
        raise ValueError("condition counts disagree with the short-circuit path")
    path = tuple(BRANCH_VALUES[tuple(count)] for count in counts)
    return fn["name"], counts, path, bool(refusal[0][4]), len(fn["mcdc_records"])


def main():
    directory = ROOT / ".reference"
    directory.mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="s03-mcdc.", dir=directory))
    print(f"Recursion decision run directory {out}", flush=True)
    source_digest, test_digest = sha(SOURCE), sha(TEST)
    (out / "msrv.txt").write_text(run(
        "cargo", "+1.99.1", "test", "--locked", "--offline", "-p", "tdns-engine", "--test",
        "dispatch", "q009_00",
    ))
    compiler = run("rustc", f"+{TOOLCHAIN}", "-vV")
    target = next(line.removeprefix("host: ") for line in compiler.splitlines() if line.startswith("host: "))
    sysroot = Path(run("rustc", f"+{TOOLCHAIN}", "--print", "sysroot").strip())
    llvm = sysroot / "lib/rustlib" / target / "bin"
    env = dict(os.environ, RUSTFLAGS="-C instrument-coverage -Z coverage-options=condition",
               CARGO_TARGET_DIR=str(out / "target"), LLVM_PROFILE_FILE=str(out / "build-%m-%p.profraw"))
    build = run("cargo", f"+{TOOLCHAIN}", "test", "--locked", "--offline", "-p", "tdns-engine",
                "--test", "dispatch", "--no-run", "--message-format=json", env=env)
    (out / "build.jsonl").write_text(build)
    binaries = [Path(row["executable"]) for row in json_lines(build)
                if row["reason"] == "compiler-artifact" and row.get("executable")
                and row["target"]["name"] == "dispatch"]
    binary, = binaries
    guard = "if !query.recursion_desired() || !allowed {"
    line, = [index for index, value in enumerate(SOURCE.read_text().splitlines(), 1) if value.strip() == guard]
    if_line = SOURCE.read_text().splitlines()[line - 1]
    observed = []
    symbols = set()
    for case, test, left, right, refused in CASES:
        raw = out / f"{case}.profraw"
        log = run(binary, "--exact", test, env=dict(env, LLVM_PROFILE_FILE=str(raw)))
        (out / f"{case}.stdout").write_text(log)
        if "1 passed; 0 failed" not in log:
            raise ValueError(f"{case} did not run exactly one passing application test")
        profdata = raw.with_suffix(".profdata")
        run(llvm / "llvm-profdata", "merge", raw, "-o", profdata)
        export = run(llvm / "llvm-cov", "export", binary, f"-instr-profile={profdata}", SOURCE)
        (out / f"{case}.json").write_text(export)
        name, counts, path, result, native = read_guard(json.loads(export), line, if_line)
        if (path, result) != ((left, right), refused):
            raise ValueError(f"{case}: observed unexpected recursion guard path {(path, result)}")
        symbols.add(name)
        observed.append({"case": case, "test": test, "branch_counts_true_false": counts,
                         "path": list(path), "refused": result, "native_records_on_symbol": native,
                         "profile_sha256": sha(raw), "coverage_export_sha256": sha(out / f"{case}.json")})
    if len(symbols) != 1 or (sha(SOURCE), sha(TEST)) != (source_digest, test_digest):
        raise ValueError("decision instantiation or build source changed during collection")
    report = {
        "compiler": compiler.splitlines(),
        "llvm_cov": run(llvm / "llvm-cov", "--version").splitlines(),
        "flags": env["RUSTFLAGS"],
        "binary_sha256": sha(binary),
        "lock_sha256": sha(ROOT / "Cargo.lock"),
        "source_sha256": source_digest,
        "test_sha256": test_digest,
        "source": str(SOURCE.relative_to(ROOT)),
        "line": line,
        "condition_order": ["!query.recursion_desired()", "!allowed"],
        "raw_profile_count": len(observed),
        "cases": observed,
    }
    (out / "observations.json").write_text(json.dumps(report, indent=2) + "\n")
    print(out / "observations.json")


if __name__ == "__main__":
    main()
