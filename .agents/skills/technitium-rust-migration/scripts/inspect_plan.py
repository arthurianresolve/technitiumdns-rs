"""Inspect migration gates, cases and outstanding work without switching branches or running builds."""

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


def snapshot(root, ref, files=("Architecture.md", "Behaviour-Questions.tsv")):
    if ref:
        ref = git(root, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    data = []
    digest = hashlib.sha256()
    for name in files:
        path = PREFIX + name
        raw = git(root, "cat-file", "blob", f"{ref}:{path}") if ref else (root / path).read_bytes()
        if len(files) > 1:
            digest.update(name.encode() + b"\0" + len(raw).to_bytes(8, "big"))
        digest.update(raw)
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


def show_gate(sid, gates):
    status, goal, criteria = gates[sid]
    print(f"{sid} [{status}] {goal}\nExit: {criteria}")


def show_focus(focus, gates, questions):
    if focus in gates:
        show_gate(focus, gates)
        selected = [row for row in questions.values() if row["gate"] == focus]
        if not selected:
            print("No first-gate questions here. Check the exit criteria for integration reruns.")
    else:
        selected = [row for row in questions.values()
                    if focus == row["id"] or focus in row["case_ids"].split(",")]
        if not selected:
            raise ValueError(f"No slice, question or registered case {focus}. Check the specialist inventories.")
    shown = set()
    for row in selected:
        sid = row["gate"]
        if focus not in gates and sid not in shown:
            show_gate(sid, gates)
            shown.add(sid)
        print(f"{row['id']} [{row['state']}] {row['question']}\n  Cases: {row['case_ids']}")
        if focus in gates:
            continue
        print(f"  First gate: {sid} | Probe: {row['probe']}\n  Closure: {row['closure_test']}")
        print(f"  Support: {row['support_ids']} | Conflicts: {row['conflict_ids']} | Review: {row['review_ref']}")
        mentioned = [s for s, (_, _, criteria) in gates.items()
                     if s != sid and row["id"] in question_ids(criteria)]
        if mentioned:
            print("Other slice rows mentioning this question: " + ", ".join(mentioned))
            for other in mentioned:
                print(f"  {other} exit: {gates[other][2]}")


def show_reopened(root, baseline, gates):
    source, digest, arch, raw = snapshot(root, baseline)
    revision, previous, _ = read_plan(arch, raw)
    print(f"Baseline plan {revision} | {source}\nArchitecture + register SHA-256: {digest}")
    reopened = [sid for sid, (state, _, _) in gates.items()
                if previous[sid][0] == "accepted" and state in {"open", "blocked"}]
    print(f"Previously accepted slices now open or blocked: {len(reopened)}")
    for sid in reopened:
        show_gate(sid, gates)


def show_pending(root, ref):
    source, digest, register = snapshot(root, ref, ("Compatibility-Deviations.tsv",))
    rows = csv.DictReader(io.StringIO(register), delimiter="\t", strict=True)
    required = {"id", "case_id", "review_status"}
    headers = rows.fieldnames or []
    if not required.issubset(headers) or len(headers) != len(set(headers)):
        raise ValueError("Missing or repeated deviation headers")
    seen = set()
    matches = []
    other = []
    for row in rows:
        if None in row or not all((row[key] or "").strip() for key in required):
            raise ValueError(f"Malformed deviation row {rows.line_num}")
        if row["id"] in seen:
            raise ValueError(f"Duplicate deviation ID {row['id']}")
        seen.add(row["id"])
        # Review status is prose. Keep unmatched IDs visible for manual review.
        if re.search(r"\b(pending|open|awaiting|needs? an independent decision)\b", row["review_status"], re.I):
            matches.append(row)
        else:
            other.append(row["id"])
    if not seen:
        raise ValueError("Empty deviation register")
    print(f"Deviations | {source}\nDeviation register SHA-256: {digest}")
    print(f"Review text indicating possible outstanding work: {len(matches)} of {len(seen)}")
    for row in matches:
        print(f"{row['id']} | {row['case_id']} | {row['review_status']}")
    if other:
        print("Other review text, inspect separately: " + ", ".join(other))


def report(args):
    root = args.root.resolve()
    if args.pending_deviations:
        show_pending(root, args.ref)
        print("Text search only. Verify each disposition in its review record.")
        return
    source, digest, arch, raw = snapshot(root, args.ref)
    rev, gates, questions = read_plan(arch, raw)
    first = next((s for s in gates if gates[s][0] != "accepted"), None)
    print(f"Plan {rev} | {source}\nArchitecture + register SHA-256: {digest}")
    print(f"First unaccepted: {first or 'none listed'} | {len(questions)} questions in register")
    if args.open_questions:
        unresolved = [row for row in questions.values() if row["state"] != "resolved"]
        print(f"Open or disputed questions: {len(unresolved)}")
        for row in unresolved:
            print(f"{row['gate']} {row['id']} [{row['state']}] {row['question']} | {row['case_ids']}")
    elif args.reopened_slices:
        show_reopened(root, args.reopened_slices, gates)
    else:
        show_focus((args.focus or first or "S15").upper(), gates, questions)
    print("Planning metadata only. Verify acceptance records, source and run evidence separately.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    selector = parser.add_mutually_exclusive_group()
    selector.add_argument("focus", nargs="?", help="Slice, question or registered case, e.g. S05, Q031 or S02-TTL-003")
    selector.add_argument("--open-questions", action="store_true", help="List open and disputed questions")
    selector.add_argument("--reopened-slices", metavar="BASE_REF",
                          help="Show slices accepted at BASE_REF and now open or blocked")
    selector.add_argument("--pending-deviations", action="store_true",
                          help="Find possible outstanding decisions in deviation review text")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Project root, default current directory")
    parser.add_argument("--ref", help="Resolve a local Git revision once, otherwise read working files")
    try:
        report(parser.parse_args())
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"Plan inspection failed: {error}\n")
