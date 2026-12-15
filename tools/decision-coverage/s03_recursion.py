#!/usr/bin/env python3
"""Measure the actual recursion refusal guard in a separate nightly build."""
import argparse
import copy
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
FLAGS = "-C instrument-coverage -Z coverage-options=condition"
DECISION = "S03-RECURSE.guard"
POLICY = "unique-cause-compatible/recursion-v1"
CONDITIONS = ("!query.recursion_desired()", "!allowed")
CASES = (
    (1, "q009_001_rd_and_permission_enter_the_resolver", True, True, ("F", "F"), False),
    (2, "q009_002_permission_without_rd_refuses", False, True, ("T", "-"), True),
    (3, "q009_003_rd_without_permission_refuses", True, False, ("F", "T"), True),
    (4, "q009_004_no_rd_or_permission_refuses", False, False, ("T", "-"), True),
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
    columns = [if_line.index(condition) + 1 for condition in CONDITIONS]
    if fn["count"] != 1 or [b[1] for b in branches] != columns or len(refusal) != 1:
        raise ValueError("the recursion guard source mapping is ambiguous")
    if refusal[0][4] not in (0, 1):
        raise ValueError("refusal body ran more than once")
    counts = [list(branch[4:6]) for branch in branches]
    if tuple(counts[0]) not in {(1, 0), (0, 1)} or (counts[1] == [0, 0]) != (counts[0] == [1, 0]):
        raise ValueError("condition counts disagree with the short-circuit path")
    path = tuple(BRANCH_VALUES[tuple(count)] for count in counts)
    return fn["name"], counts, path, bool(refusal[0][4]), len(fn["mcdc_records"])


def observed_inputs(log, case):
    number, test, rd, allowed, _, refused = case
    records = [line.split()[1:] for line in log.splitlines() if line.startswith("recursion-observation ")]
    if f"test {test} ... ok" not in log.splitlines() or "1 passed; 0 failed" not in log:
        raise ValueError("no passing application verdict for the observed invocation")
    if len(records) != 1 or len(records[0]) != 6:
        raise ValueError("expected one complete request and policy observation")
    reply, peer, seen_rd, result, rcode, calls = records[0]
    if (reply, seen_rd, result, rcode, calls) != (
        str(number), str(rd).lower(), str(allowed).lower(), "5" if refused else "0",
        "0" if refused else "1",
    ):
        raise ValueError("independent recursion observation disagrees with the application case")
    if peer != ("127.0.0.1" if allowed else "127.0.0.2"):
        raise ValueError("policy witness does not match the controlled kernel peer")
    return {"reply_id": int(reply), "policy_peer": peer, "rd": rd, "allowed": allowed,
            "rcode": int(rcode), "resolver_entries": int(calls)}


def pair(a, b, target):
    if a["build"] != b["build"] or a["compiled_occurrence"] != b["compiled_occurrence"]:
        raise ValueError("cannot pair different builds or decision occurrences")
    if a["case"] == b["case"] or a["evaluation"] == b["evaluation"]:
        return None
    if "-" in (a["path"][target], b["path"][target]) or a["path"][target] == b["path"][target]:
        return None
    if a["refused"] == b["refused"]:
        return None
    other = 1 - target
    a_value, b_value = a["path"][other], b["path"][other]
    proof = "evaluated and held fixed"
    if "-" in (a_value, b_value):
        # The only completion allowed by this rule is reading the unchanged,
        # precomputed Boolean argument supplied by the observed IP policy.
        if other != 1 or (a["inputs"]["policy_peer"], a["inputs"]["allowed"]) != (
            b["inputs"]["policy_peer"], b["inputs"]["allowed"]
        ):
            return None
        observed = "F" if a["inputs"]["allowed"] else "T"
        if {a_value, b_value} != {"-", observed}:
            return None
        proof = "independently observed the same precomputed permission from the same kernel peer"
    elif a_value != b_value:
        return None
    return {"id": f"{DECISION}.C{target + 1}.{a['case']}.{b['case']}",
            "condition": CONDITIONS[target], "evaluations": [a["evaluation"], b["evaluation"]],
            "non_target_proof": proof, "verdict": "eligible", "rule": POLICY}


def evaluate_pairs(observations):
    return [p for target in range(len(CONDITIONS))
            for index, a in enumerate(observations) for b in observations[index + 1:]
            if (p := pair(a, b, target)) is not None]


def expect_rejection(name, action, reason):
    try:
        action()
    except ValueError as error:
        if reason in str(error):
            return name
        raise
    raise ValueError(f"negative control passed unexpectedly: {name}")


def verify_digest(path, expected, label):
    if sha(path) != expected:
        raise ValueError(f"{label} digest mismatch")


def hashes():
    return {"source_sha256": sha(SOURCE), "test_sha256": sha(TEST), "lock_sha256": sha(ROOT / "Cargo.lock"),
            "collector_sha256": sha(Path(__file__).resolve())}


def environment():
    compiler = run("rustc", f"+{TOOLCHAIN}", "-vV")
    target = next(line.removeprefix("host: ") for line in compiler.splitlines() if line.startswith("host: "))
    sysroot = Path(run("rustc", f"+{TOOLCHAIN}", "--print", "sysroot").strip())
    llvm = sysroot / "lib/rustlib" / target / "bin"
    identity = {"compiler": compiler.splitlines(), "target": target,
                "llvm_cov": run(llvm / "llvm-cov", "--version").splitlines(), "flags": FLAGS}
    return identity, llvm, sysroot / "bin/rustc"


def case_id(case):
    return f"S03-RECURSE-{case[0]:03}"


def capture():
    directory = ROOT / ".reference"
    directory.mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="s03-mcdc.", dir=directory))
    print(f"Recursion decision run directory {out}", flush=True)
    inputs = hashes()
    msrv = run("cargo", "+1.99.1", "test", "--locked", "--offline", "-p", "tdns-engine",
               "--test", "dispatch", "q009_00")
    (out / "msrv.txt").write_text(msrv)
    identity, _, _ = environment()
    env = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(out / "target"),
               LLVM_PROFILE_FILE=str(out / "build-%m-%p.profraw"))
    build = run("cargo", f"+{TOOLCHAIN}", "test", "--locked", "--offline", "-p", "tdns-engine",
                "--test", "dispatch", "--no-run", "--message-format=json", env=env)
    (out / "build.jsonl").write_text(build)
    binary, = [Path(row["executable"]) for row in json_lines(build)
               if row["reason"] == "compiler-artifact" and row.get("executable")
               and row["target"]["name"] == "dispatch"]
    artifacts = {}
    for case in CASES:
        case_name, test = case_id(case), case[1]
        raw, stdout = (out / f"{case_name}.{extension}" for extension in ("profraw", "stdout"))
        stdout.write_text(run(binary, "--exact", test, "--nocapture", env=dict(env, LLVM_PROFILE_FILE=str(raw))))
        artifacts[case_name] = {"raw": sha(raw), "stdout": sha(stdout)}
    if hashes() != inputs:
        raise ValueError("build inputs changed during collection")
    record = {"commit": run("git", "rev-parse", "HEAD").strip(), "build": identity, "inputs": inputs,
              "profile": "test, default features", "binary": str(binary.relative_to(out)),
              "binary_sha256": sha(binary), "artifacts": artifacts, "msrv_sha256": sha(out / "msrv.txt")}
    (out / "build-record.json").write_text(json.dumps(record, indent=2) + "\n")
    return out


def export_coverage(llvm, binary, target, profiles):
    run(llvm / "llvm-profdata", "merge", *profiles, "-o", target)
    return run(llvm / "llvm-cov", "export", binary, f"-instr-profile={target}", SOURCE)


def replay(out):
    record = json.loads((out / "build-record.json").read_text())
    identity, llvm, other_binary = environment()
    if record["build"] != identity or record["inputs"] != hashes():
        raise ValueError("coverage compiler, collector or build inputs differ")
    binary = out / record["binary"]
    verify_digest(binary, record["binary_sha256"], "binary")
    verify_digest(out / "msrv.txt", record["msrv_sha256"], "MSRV verdict")
    guard = "if !query.recursion_desired() || !allowed {"
    line, = [index for index, value in enumerate(SOURCE.read_text().splitlines(), 1) if value.strip() == guard]
    if_line = SOURCE.read_text().splitlines()[line - 1]
    measured, exports, profiles, logs = [], [], [], []
    replay_dir = Path(tempfile.mkdtemp(prefix="replay.", dir=out))
    for case in CASES:
        name = case_id(case)
        raw, stdout = (out / f"{name}.{extension}" for extension in ("profraw", "stdout"))
        verify_digest(raw, record["artifacts"][name]["raw"], name)
        verify_digest(stdout, record["artifacts"][name]["stdout"], name)
        profile = replay_dir / f"{name}.profdata"
        export = export_coverage(llvm, binary, profile, [raw])
        coverage_path = replay_dir / f"{name}.json"
        coverage_path.write_text(export)
        coverage = json.loads(export)
        compiled, counts, path, refused, native = read_guard(coverage, line, if_line)
        if (path, refused) != case[-2:]:
            raise ValueError(f"{name}: observed unexpected recursion guard path {(path, refused)}")
        log = stdout.read_text()
        measured.append({"case": name, "test": case[1], "build": record["binary_sha256"],
                         "compiled_occurrence": compiled, "evaluation": sha(raw),
                         "inputs": observed_inputs(log, case), "application": "pass",
                         "branch_counts_true_false": counts, "path": list(path), "refused": refused,
                         "native_records_on_symbol": native, "coverage_export_sha256": sha(coverage_path)})
        exports.append(coverage)
        profiles.append(raw)
        logs.append(log)
    if len({item["evaluation"] for item in measured}) != len(CASES):
        raise ValueError("request observations do not have distinct profiles")

    pairs = evaluate_pairs(measured)
    if {(p["condition"], tuple(p["evaluations"])) for p in pairs} != {
        (CONDITIONS[0], (measured[0]["evaluation"], measured[1]["evaluation"])),
        (CONDITIONS[1], (measured[0]["evaluation"], measured[2]["evaluation"])),
    }:
        raise ValueError("unexpected set of recursion independence pairs")

    merged = json.loads(export_coverage(llvm, binary, replay_dir / "merged.profdata", profiles[:2]))
    lost = copy.deepcopy(exports[1])
    for item in lost["data"]:
        for fn in item["functions"]:
            if fn["name"] == measured[1]["compiled_occurrence"]:
                fn["branches"] = [b for b in fn["branches"] if (b[0], b[1]) != (line, if_line.index("!allowed") + 1)]
    different_build = dict(measured[1], build=sha(other_binary))
    failed_log = logs[0].replace(" ... ok", " ... FAILED").replace("1 passed; 0 failed", "0 passed; 1 failed")
    controls = [
        expect_rejection("wrong binary", lambda: verify_digest(other_binary, record["binary_sha256"], "binary"), "digest mismatch"),
        expect_rejection("wrong source map", lambda: read_guard(exports[0], line + 1, if_line), "instantiation"),
        expect_rejection("merged cases", lambda: read_guard(merged, line, if_line), "mapping is ambiguous"),
        expect_rejection("missing condition mistaken for skip", lambda: read_guard(lost, line, if_line), "mapping is ambiguous"),
        expect_rejection("failed application test", lambda: observed_inputs(failed_log, CASES[0]), "no passing application"),
        expect_rejection("cross-build pair", lambda: pair(measured[0], different_build, 0), "different builds"),
    ]
    if [p["condition"] for p in evaluate_pairs([measured[i] for i in (0, 2, 3)])] != [CONDITIONS[1]]:
        raise ValueError("missing RD test failed to reopen the RD obligation")
    if pair(measured[0], measured[3], 0) is not None:
        raise ValueError("two changed inputs incorrectly formed a pair")
    controls += ["remove RD case", "change both inputs"]
    report = {"build": record["build"], "commit": record["commit"], "inputs": record["inputs"],
              "binary_sha256": record["binary_sha256"], "profile": record["profile"],
              "source": str(SOURCE.relative_to(ROOT)), "line": line, "decision": DECISION,
              "condition_order": list(CONDITIONS), "observations": measured, "pairs": pairs,
              "controls_rejected": controls}
    result = replay_dir / "observations.json"
    result.write_text(json.dumps(report, indent=2) + "\n")
    print(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", type=Path, help="rebuild observations from a retained run")
    args = parser.parse_args()
    replay(args.replay.resolve() if args.replay else capture())


if __name__ == "__main__":
    main()
