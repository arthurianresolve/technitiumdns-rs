#!/usr/bin/env python3
"""Measure the actual UDP glue retry decision on isolated socket requests."""
import argparse
import json
import os
from pathlib import Path
import tempfile

from s03_recursion import BRANCH_VALUES, FLAGS, ROOT, TOOLCHAIN, environment, json_lines, run, sha


SOURCE = ROOT / "crates/tdns-wire/src/datagram/encode.rs"
TEST = ROOT / "crates/tdns-transport/tests/udp_budget.rs"
DECISION = "S03-UDP-002.glue-retry"
CONDITIONS = ("!reply.additionals.is_empty()", "first question has eligible service type")
CASES = (
    (401, "s03_udp_glue_mx_with_glue_and_oversized_answers", "MX", 40, True, 0, ("T", "T"), True),
    (402, "s03_udp_glue_mx_without_glue_and_oversized_answers", "MX", 0, True, 0, ("F", "-"), False),
    (403, "s03_udp_glue_txt_with_glue_truncates", "TXT", 40, True, 0, ("T", "F"), False),
    (404, "s03_udp_glue_mx_with_glue_and_fitting_answer", "MX", 40, False, 1, ("T", "T"), True),
)


def locate(text, *, first=False):
    lines = SOURCE.read_text().splitlines()
    hits = [index for index, value in enumerate(lines, 1) if value.strip() == text]
    if len(hits) != (2 if first else 1):
        raise ValueError(f"unexpected source occurrences for {text}")
    line = hits[0]
    return line, lines[line - 1].index(text) + 1


def read_guard(report):
    left = locate("if !reply.additionals.is_empty()")
    left = left[0], left[1] + len("if ")
    right = locate("&& reply.questions.first().is_some_and(|query| {")
    right = right[0], right[1] + len("&& ")
    body = locate("reply.additionals = &[];", first=True)
    measurements = []
    for item in report["data"]:
        for fn in item["functions"]:
            if not fn["count"] or "17encode_public_udp" not in fn["name"]:
                continue
            branches = [b for b in fn["branches"] if tuple(b[:2]) in (left, right)
                        and Path(fn["filenames"][b[6]]) == SOURCE]
            if not branches:
                continue
            retry = [r for r in fn["regions"] if r[0] == body[0] and Path(fn["filenames"][r[5]]) == SOURCE]
            measurements.append((fn, branches, retry))
    if len(measurements) != 1:
        raise ValueError(f"expected exactly one UDP glue decision; found {len(measurements)}")
    fn, branches, retry = measurements[0]
    if fn["count"] != 1 or [tuple(b[:2]) for b in branches] != [left, right] or len(retry) != 1:
        raise ValueError(f"ambiguous UDP glue source mapping: {branches}, {retry}")
    counts = [list(branch[4:6]) for branch in branches]
    if tuple(counts[0]) not in {(1, 0), (0, 1)} or (counts[1] == [0, 0]) != (counts[0] == [0, 1]):
        raise ValueError("condition counts disagree with the short-circuit path")
    path = tuple(BRANCH_VALUES[tuple(count)] for count in counts)
    if retry[0][4] != int(path == ("T", "T")):
        raise ValueError("retry body disagrees with the observed conditions")
    return fn["name"], counts, path, bool(retry[0][4]), [left, right]


def observed_inputs(log, case):
    number, test, kind, additionals, truncated, answers, _, _ = case
    records = [line.split()[1:] for line in log.splitlines() if line.startswith("glue-observation ")]
    if f"test {test} ... ok" not in log.splitlines() or "1 passed; 0 failed" not in log or len(records) != 1:
        raise ValueError("missing passing UDP socket observation")
    reply, query_type, glue, full_bytes, udp_bytes, tc, retained = records[0]
    if (reply, query_type, glue, tc, retained) != (
        str(number), kind, str(additionals), str(truncated).lower(), str(answers),
    ) or not int(udp_bytes) <= 512 < int(full_bytes):
        raise ValueError("independent UDP observation does not match the reviewed fixture")
    return {"reply_id": int(reply), "kind": query_type, "additionals": int(glue),
            "full_bytes": int(full_bytes), "udp_bytes": int(udp_bytes), "truncated": truncated,
            "answers": int(retained)}


def pairs(observations):
    first, no_glue, txt, _ = observations
    if first["inputs"]["kind"] != no_glue["inputs"]["kind"] or no_glue["path"][1] != "-":
        raise ValueError("missing independent evidence for the skipped service-type operand")
    if first["path"][0] != txt["path"][0] or first["inputs"]["additionals"] != txt["inputs"]["additionals"]:
        raise ValueError("eligible and ineligible requests must both contain additional records")
    result = []
    for index, (other, proof) in enumerate((
        (no_glue, "same single immutable MX question; compiled right operand remains skipped"),
        (txt, "both evaluated the presence of the same additional records as true"),
    )):
        if (first["retry"] == other["retry"] or first["path"][index] == other["path"][index]
            or "-" in (first["path"][index], other["path"][index])):
            raise ValueError("target condition and decision outcome must change together")
        result.append({"id": f"{DECISION}.C{index + 1}", "condition": CONDITIONS[index],
                       "evaluations": [first["evaluation"], other["evaluation"]],
                       "non_target_proof": proof, "verdict": "eligible",
                       "rule": "unique-cause-compatible/udp-glue-v1"})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, default=ROOT / ".reference")
    directory = parser.parse_args().work.resolve()
    directory.mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="s03-udp.", dir=directory))
    print(f"UDP decision run directory {out}", flush=True)
    hashes = {str(p.relative_to(ROOT)): sha(p) for p in (SOURCE, TEST, ROOT / "crates/tdns-wire/src/datagram.rs", ROOT / "fuzz/udp-budget.tsv", ROOT / "Cargo.lock", Path(__file__).resolve())}
    msrv = run("cargo", "+1.99.1", "test", "--locked", "--offline", "-p", "tdns-transport",
               "--test", "udp_budget", "s03_udp_glue")
    (out / "msrv.txt").write_text(msrv)
    identity, llvm, _ = environment()
    env = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(out / "target"),
               LLVM_PROFILE_FILE=str(out / "build-%m-%p.profraw"))
    build = run("cargo", f"+{TOOLCHAIN}", "test", "--locked", "--offline", "-p", "tdns-transport",
                "--test", "udp_budget", "--no-run", "--message-format=json", env=env)
    (out / "build.jsonl").write_text(build)
    binary, = [Path(row["executable"]) for row in json_lines(build)
               if row["reason"] == "compiler-artifact" and row.get("executable")
               and row["target"]["name"] == "udp_budget"]
    measured, instantiations = [], set()
    for case in CASES:
        case_name = f"S03-UDP-002-GLUE-{case[0] - 400:03}"
        raw, profile, coverage, stdout = (out / f"{case_name}.{suffix}" for suffix in (
            "profraw", "profdata", "json", "stdout",
        ))
        log = run(binary, "--exact", case[1], "--nocapture", env=dict(env, LLVM_PROFILE_FILE=str(raw)))
        stdout.write_text(log)
        run(llvm / "llvm-profdata", "merge", raw, "-o", profile)
        coverage.write_text(run(llvm / "llvm-cov", "export", binary, f"-instr-profile={profile}", SOURCE))
        compiled, counts, path, retry, locations = read_guard(json.loads(coverage.read_text()))
        if (path, retry) != case[-2:]:
            raise ValueError(f"{case_name}: unexpected glue decision path {(path, retry)}")
        instantiations.add(compiled)
        measured.append({
            "case": case_name, "test": case[1], "evaluation": sha(raw), "inputs": observed_inputs(log, case),
            "application": "pass", "condition_locations": locations, "branch_counts_true_false": counts,
            "path": list(path), "retry": retry, "coverage_export_sha256": sha(coverage),
        })
    if len(instantiations) != 1 or len({o["evaluation"] for o in measured}) != len(CASES):
        raise ValueError("the observations do not identify separate runs of one compiled decision")
    if any(sha(ROOT / path) != digest for path, digest in hashes.items()):
        raise ValueError("build inputs changed during collection")
    report = {"build": identity, "commit": run("git", "rev-parse", "HEAD").strip(), "inputs": hashes,
              "profile": "test, default features", "binary_sha256": sha(binary), "decision": DECISION,
              "compiled_occurrence": instantiations.pop(), "observations": measured, "pairs": pairs(measured)}
    result = out / "observations.json"
    result.write_text(json.dumps(report, indent=2) + "\n")
    print(result)


if __name__ == "__main__":
    main()
