"""Observe selected S02 decisions in actual Rust source with per-case LLVM profiles."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DRIVER = ROOT / "tools/decision-coverage/s02.rs"
TTL = ROOT / "crates/tdns-wire/src/ttl.rs"
ZONE = ROOT / "crates/tdns-legacy/src/envelope.rs"
SEEDS = ROOT / "technitiumdns-rs/Technitium-Rust-TTL-Inputs.jsonl"
EXPECTED = ROOT / "evidence/s00/review-2026-12-15/ttl-expected.jsonl"


def run(*args, env=None):
    return subprocess.run(args, cwd=ROOT, env=env, check=True, stdout=subprocess.PIPE).stdout


def read_cases():
    inputs = {record["id"]: record["input"] for record in map(json.loads, SEEDS.read_text().splitlines())}
    expected = {record["id"]: record.get("text") for record in map(json.loads, EXPECTED.read_text().splitlines())}
    yield from ((f"S02-TTL-{i}", "format", str(inputs[f"S02-TTL-{i}"]), expected[f"S02-TTL-{i}"])
                for i in ("015", "018", "019"))
    # Synthetic envelope prefixes exercise branches without relying on DNS state.
    yield from ((f"S02-DZ-PROBE-{n:02}", "zone", data, verdict) for n, (data, verdict) in enumerate((
        ("445a0201000000", "v2"), ("445a0202000000", "budget-2"),
        ("445a0200000000", "count-0"), ("445a02", "truncated"),
        ("5a5a0201000000", "magic"), ("445a030101000000", "v3"),
        ("445a040e", "v4"), ("445a040f", "info-15"), ("445a0400", "info-0"),
        ("445a05", "envelope-5"),
    ), start=1))


def observed_branch(functions, source, name, statement):
    lines = source.read_text().splitlines()
    source_line, = (i for i, line in enumerate(lines, start=1) if line.strip() == statement)
    function, = (item for item in functions
                 if item["name"].endswith(name) and any(Path(path).resolve() == source for path in item["filenames"]))
    matches = [branch for branch in function["branches"] if branch[0] == source_line]
    if not matches:
        return None
    branch, = matches
    return {"true": branch[4], "false": branch[5], "line": source_line, "function_calls": function["count"]}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", default="nightly-2026-11-09")
    parser.add_argument("--output-root", type=Path, default=ROOT / ".reference")
    args = parser.parse_args()
    args.output_root.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="s02-decisions.", dir=args.output_root)).resolve()
    toolchain = f"+{args.toolchain}"
    tool_info = run("rustc", toolchain, "-vV").decode()
    host = next(line.removeprefix("host: ") for line in tool_info.splitlines() if line.startswith("host: "))
    llvm = Path(run("rustc", toolchain, "--print", "sysroot").decode().strip()) / "lib/rustlib" / host / "bin"
    normal = out / "normal"
    measured = out / "measured"
    run("rustc", "+1.99.1", "--edition=2024", "-A", "dead_code", DRIVER, "-o", normal)
    run("rustc", toolchain, "--edition=2024", "-A", "dead_code", "-C", "opt-level=0",
        "-C", "instrument-coverage", "-Z", "coverage-options=condition", DRIVER, "-o", measured)
    results = {}
    for case, operation, value, expected in read_cases():
        raw = out / f"{case}.profraw"
        prof = raw.with_suffix(".profdata")
        ordinary = run(normal, operation, value).decode().removesuffix("\n")
        instrumented = run(measured, operation, value, env={**os.environ, "LLVM_PROFILE_FILE": str(raw)}).decode().removesuffix("\n")
        if ordinary != expected or instrumented != expected:
            raise ValueError(f"{case}: ordinary={ordinary!r}, instrumented={instrumented!r}, expected={expected!r}")
        run(llvm / "llvm-profdata", "merge", raw, "-o", prof)
        export = run(llvm / "llvm-cov", "export", measured, f"-instr-profile={prof}")
        (out / f"{case}.json").write_bytes(export)
        item, = json.loads(export)["data"]
        functions = item["functions"]
        if operation == "format":
            branches = {
                "zero": observed_branch(functions, TTL, "6format", "if seconds == 0 {"),
                "unit": observed_branch(functions, TTL, "6format", "if seconds >= size {"),
            }
            counts = [(b["true"], b["false"]) for b in branches.values() if b is not None]
            wanted = {"S02-TTL-015": [(1, 0), (0, 0)], "S02-TTL-018": [(0, 1), (1, 4)], "S02-TTL-019": [(0, 1), (2, 3)]}
            if counts != wanted[case] or any(b["function_calls"] != 1 for b in branches.values()):
                raise ValueError(f"{case}: formatter branch counts differ: {branches}")
        else:
            branches = {
                "magic": observed_branch(functions, ZONE, "12inspect_zone", 'if [*d, *z] != *b"DZ" {'),
                "info_version": observed_branch(functions, ZONE, "12inspect_zone", "if !(1..=14).contains(&info_version) {"),
                "count_valid": observed_branch(functions, ZONE, "12count_prefix",
                                               "let Some(count) = u32::try_from(count).ok().and_then(NonZeroU32::new) else {"),
                "record_budget": observed_branch(functions, ZONE, "12count_prefix", "if count > max_records {"),
            }
            wanted = {
                "01": ("F", "-", "T", "F"), "02": ("F", "-", "T", "T"),
                "03": ("F", "-", "F", "-"), "04": ("F", "-", "-", "-"),
                "05": ("T", "-", "-", "-"), "06": ("F", "-", "T", "F"),
                "07": ("F", "F", "-", "-"), "08": ("F", "T", "-", "-"),
                "09": ("F", "T", "-", "-"), "10": ("F", "-", "-", "-"),
            }
            directions = {(1, 0): "T", (0, 1): "F", (0, 0): "-"}
            if any(branch is None for branch in branches.values()):
                raise ValueError(f"{case}: missing branch mapping")
            seen = tuple(directions[b["true"], b["false"]] for b in branches.values())
            if seen != wanted[case[-2:]]:
                raise ValueError(f"{case}: envelope branch path differs: {branches}")
        results[case] = {"operation": operation, "input": value,
                         "ordinary": ordinary, "instrumented": instrumented,
                         "branches": branches, "native_mcdc_count": item["totals"]["mcdc"]["count"],
                         "profile_sha256": digest(prof)}
    report = {
        "scope": "Production-source functions, single isolated execution per build and case. Branch counts only.",
        "instrumented_compiler": tool_info, "ordinary_compiler": run("rustc", "+1.99.1", "-vV").decode(),
        "binary_sha256": {"ordinary": digest(normal), "instrumented": digest(measured)},
        "source_sha256": {str(path.relative_to(ROOT)): digest(path) for path in (DRIVER, TTL, ZONE, SEEDS, EXPECTED)},
        "cases": results,
    }
    (out / "checked.json").write_text(json.dumps(report, indent=2) + "\n")
    print(out)


if __name__ == "__main__":
    main()
