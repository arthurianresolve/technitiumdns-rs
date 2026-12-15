"""Show a project slice or behaviour question without switching branches or running builds."""

import argparse
import csv
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess

PREFIX = "technitiumdns-rs/Technitium-Rust-"
SLICES = [f"S{i:02}" for i in range(16)]


def git(root, *args):
    result = subprocess.run(
        ["git", "-C", str(root), *args],
        env={**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1"},
        capture_output=True, check=False,
    )
    if result.returncode:
        raise ValueError(f"Git could not read {args[-1]!r}. Check the root and local ref.")
    return result.stdout


def snapshot(root, ref):
    if ref:
        ref = git(root, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    data = []
    digest = hashlib.sha256()
    for name in ("Architecture.md", "Behaviour-Questions.tsv"):
        path = PREFIX + name
        raw = git(root, "cat-file", "blob", f"{ref}:{path}") if ref else (root / path).read_bytes()
        digest.update(name.encode() + b"\0" + len(raw).to_bytes(8, "big") + raw)
        data.append(raw.decode("utf-8-sig"))
    return ref or f"working files at {root}", digest.hexdigest(), *data


def question_ids(text):
    """Expand exit criteria such as Q001–Q007 without assuming a fixed register size."""
    for start, end in re.findall(r"\bQ([0-9]{3})\b(?:\s*[-–]\s*Q([0-9]{3})\b)?", text):
        if end and end < start:
            raise ValueError(f"Reversed question range Q{start} to Q{end}")
        for num in range(int(start), int(end or start) + 1):
            yield f"Q{num:03}"


def read_plan(architecture, register):
    revision = re.search(r"^\*\*Revision ([\d.]+)\*\*", architecture, re.M)
    if not revision:
        raise ValueError("Missing architecture revision")
    gates = {}
    for line in architecture.splitlines():
        if not re.match(r"^\|\s*S\d\d\s*\|", line):
            continue
        fields = [s.strip() for s in line.strip("|").split("|")]
        if len(fields) != 4 or any(not s for s in fields):
            raise ValueError("Review the slice table format")
        sid, status, goal, criteria = fields
        # The plan links accepted statuses to the corresponding review record.
        link = re.fullmatch(r"\[(\w+)\]\([^)]+\)", status)
        state = link[1] if link else status
        if sid in gates or state not in {"open", "planned", "blocked", "accepted"}:
            raise ValueError(f"Duplicate slice or unknown status at {sid}")
        if state == "accepted" and not link:
            raise ValueError(f"{sid} lacks an acceptance link")
        gates[sid] = state, goal, criteria
    if list(gates) != SLICES:
        raise ValueError("Expected S00 through S15 exactly once in order")

    rows = csv.DictReader(io.StringIO(register), delimiter="\t", strict=True)
    required = {"id", "revision", "gate", "state", "case_ids", "question", "probe",
                "closure_test", "support_ids", "conflict_ids", "review_ref"}
    headers = rows.fieldnames or []
    if not required.issubset(headers) or len(set(headers)) != len(headers):
        raise ValueError("Missing or repeated question headers")
    questions = {}
    for row in rows:
        if None in row or not all((row[k] or "").strip() for k in required):
            raise ValueError(f"Malformed question row {rows.line_num}")
        key, gate, state = row["id"], row["gate"], row["state"]
        if not re.fullmatch(r"Q\d{3}", key) or key in questions or gate not in gates:
            raise ValueError(f"Invalid question, duplicate ID or unknown gate at {key}")
        if not re.fullmatch(r"[1-9][0-9]*", row["revision"]):
            raise ValueError(f"{key} has invalid revision")
        if state not in {"open", "disputed", "resolved"}:
            raise ValueError(f"{key} has unknown state {state}")
        if state == "resolved" and "-" in (row["support_ids"], row["review_ref"]):
            raise ValueError(f"{key} lacks support or review")
        if state != "resolved" and gates[gate][0] == "accepted":
            raise ValueError(f"{gate} claims acceptance with {key} still {state}")
        ids = row["case_ids"].split(",")
        if len(set(ids)) != len(ids) or not all(re.fullmatch(r"S\d\d-[\w-]+", c) for c in ids):
            raise ValueError(f"{key} has missing, malformed or repeated case IDs")
        questions[key] = row
    if not questions:
        raise ValueError("Empty question register")
    for sid, (_, _, criteria) in gates.items():
        missing = set(question_ids(criteria)) - questions.keys()
        if missing:
            raise ValueError(f"{sid} refers to missing questions {', '.join(sorted(missing))}")
    return revision[1], gates, questions


def report(args):
    source, digest, arch, raw = snapshot(args.root.resolve(), args.ref)
    rev, gates, questions = read_plan(arch, raw)
    first = next((s for s in gates if gates[s][0] != "accepted"), None)
    focus = (args.focus or first or "S15").upper()
    owners = [q for q, row in questions.items() if focus in row["case_ids"].split(",")]
    if len(owners) > 1:
        raise ValueError(f"{focus} links to multiple questions. Select one of {', '.join(owners)}")
    if owners:
        focus = owners[0]
    if focus in questions:
        selected = [questions[focus]]
        sid = selected[0]["gate"]
    elif focus in gates:
        sid = focus
        selected = [r for r in questions.values() if r["gate"] == sid]
    else:
        raise ValueError(f"No slice, question or registered case {focus}. Check the specialist inventories.")
    status, goal, criteria = gates[sid]
    print(f"Plan {rev} | {source}\nArchitecture + register SHA-256: {digest}")
    print(f"First unaccepted: {first or 'none listed'} | {len(questions)} questions in register")
    print(f"{sid} [{status}] {goal}\nExit: {criteria}")
    for row in selected:
        print(f"{row['id']} [{row['state']}] {row['question']}\n  Cases: {row['case_ids']}")
        if focus in questions:
            print(f"  Probe: {row['probe']}\n  Closure: {row['closure_test']}")
            print(f"  Support: {row['support_ids']} | Conflicts: {row['conflict_ids']} | Review: {row['review_ref']}")
    if focus in questions:
        mentioned = [s for s, (_, _, text) in gates.items()
                     if s != sid and focus in question_ids(text)]
        if mentioned:
            print("Other slice rows mentioning this question: " + ", ".join(mentioned))
    if not selected:
        print("No first-gate questions here. Check the exit criteria for integration reruns.")
    print("Planning metadata only. Verify acceptance records, source and run evidence separately.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("focus", nargs="?", help="Slice, question or registered case, e.g. S05, Q031 or S02-TTL-003")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Project root, default current directory")
    parser.add_argument("--ref", help="Resolve a local Git revision once, otherwise read working files")
    try:
        report(parser.parse_args())
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"Plan inspection failed: {error}\n")
