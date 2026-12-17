"""Check isolated test vectors against hand-reviewed Rust conditions."""

import hashlib
import json
from pathlib import Path
import sys

SOURCE = Path("tools/decision-coverage/probe.rs").resolve()
CASES = SOURCE.with_name("cases.tsv")


def inspect(output):
    observed = {}
    for line in (output / "outcomes.tsv").read_text().splitlines():
        case, expected, actual = line.split("\t")
        if case in observed or expected != actual:
            raise ValueError(f"{case}: duplicate case or failed functional outcome")
        observed[case] = actual
    summary = {}
    for line in CASES.read_text().splitlines():
        decision, a, b, c, expected, hand_path = line.split()
        case = f"{decision}-{a}{b}{c}"
        if observed.pop(case, None) != expected:
            raise ValueError(f"{case}: missing or changed outcome")
        data, = json.loads((output / f"{case}.json").read_bytes())["data"]
        functions = [function for function in data["functions"] if function["name"].endswith(decision)]
        function, = functions
        if function["count"] != 1 or function["filenames"] != [str(SOURCE)]:
            raise ValueError(f"{case}: incompatible case profile or source map")
        if hand_path == "unsupported":
            if function["branches"]:
                raise ValueError(f"{case}: review new mappings for this pattern")
            measured = None
        else:
            branches = function["branches"]
            if len(branches) != len(hand_path):
                raise ValueError(f"{case}: missing condition data")
            measured = "".join({(1, 0): "T", (0, 1): "F", (0, 0): "-"}
                               [tuple(branch[4:6])] for branch in branches)
            if measured != hand_path:
                raise ValueError(f"{case}: expected {hand_path}, observed {measured}")
        summary[case] = {"expected_outcome": expected, "verified_branch_path": measured,
                         "llvm_mcdc_records": len(function["mcdc_records"])}
    if observed:
        raise ValueError(f"unexpected cases: {sorted(observed)}")
    return summary


if __name__ == "__main__":
    output = Path(sys.argv[1])
    toolchain = (output / "toolchain.txt").read_text()
    report = {"scope": "S01 instrumented probe only. No product coverage credit.",
              "toolchain": toolchain, "source_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
              "binary_sha256": hashlib.sha256((output / "probe").read_bytes()).hexdigest(),
              "cases": inspect(output)}
    (output / "checked.json").write_text(json.dumps(report, indent=2) + "\n")
