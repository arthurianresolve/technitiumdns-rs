"""Inspect migration gates, cases and outstanding work without switching branches or running builds."""

import argparse
from collections import Counter
import csv
from dataclasses import dataclass
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess

PREFIX = "technitiumdns-rs/Technitium-Rust-"
LEDGER = "technitiumdns-rs/Technitium-Material-Improvements.md"
DEVIATIONS = PREFIX + "Compatibility-Deviations.tsv"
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


class Snapshot:
    """Keep optional ledgers and linked reviews on the same revision as the plan."""

    def __init__(self, root, ref):
        self.root = root.resolve()
        self.commit = None
        if ref:
            self.commit = git(root, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
        self.source = self.commit or f"working files at {self.root}"

    def read(self, path, *, optional=False):
        if self.commit:
            if optional and not git(self.root, "ls-tree", "--name-only", self.commit, "--", path):
                return None
            return git(self.root, "cat-file", "blob", f"{self.commit}:{path}")
        file = (self.root / path).resolve()
        if not file.is_relative_to(self.root):
            raise ValueError(f"Path outside the project: {path}")
        if optional and not file.exists():
            return None
        return file.read_bytes()

    def plan(self):
        data = []
        digest = hashlib.sha256()
        for name in ("Architecture.md", "Behaviour-Questions.tsv"):
            raw = self.read(PREFIX + name)
            digest.update(name.encode() + b"\0" + len(raw).to_bytes(8, "big"))
            digest.update(raw)
            data.append(raw.decode("utf-8-sig"))
        return digest.hexdigest(), *read_plan(*data)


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
    scoped_open_questions = {}
    for line in architecture.splitlines():
        if not re.match(r"^\|\s*S\d\d\s*\|", line):
            continue
        fields = [s.strip() for s in line.strip("|").split("|")]
        if len(fields) != 4 or any(not s for s in fields):
            raise ValueError("Review the slice table format")
        sid, status, goal, criteria = fields
        # The plan links accepted statuses to the corresponding review record.
        link = re.fullmatch(
            r"\[(\w+)(?:; open follow-up ((?:Q\d{3})(?:,Q\d{3})*))?\]\([^)]+\)", status
        )
        state = link[1] if link else status
        if sid in gates or state not in {"open", "planned", "blocked", "accepted"}:
            raise ValueError(f"Duplicate slice or unknown status at {sid}")
        if state == "accepted" and not link:
            raise ValueError(f"{sid} lacks an acceptance link")
        # A scoped acceptance may retain explicitly named open extension questions.
        if link and link[2]:
            followups = link[2].split(",")
            if state != "accepted" or len(set(followups)) != len(followups):
                raise ValueError(f"Invalid scoped follow-up declaration at {sid}")
            scoped_open_questions[sid] = set(followups)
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
        if (state != "resolved" and gates[gate][0] == "accepted"
                and key not in scoped_open_questions.get(gate, set())):
            raise ValueError(f"{gate} claims acceptance with {key} still {state}")
        ids = row["case_ids"].split(",")
        if len(set(ids)) != len(ids) or not all(re.fullmatch(r"S\d\d-[\w-]+", c) for c in ids):
            raise ValueError(f"{key} has missing, malformed or repeated case IDs")
        questions[key] = row
    for sid, followups in scoped_open_questions.items():
        for key in followups:
            row = questions.get(key)
            if row is None or row["gate"] != sid or row["state"] == "resolved":
                raise ValueError(f"{sid} open follow-up {key} is missing, assigned elsewhere or resolved")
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


def show_questions(selected, gates, *, brief=False):
    shown = set()
    for row in selected:
        sid = row["gate"]
        if not brief and sid not in shown:
            show_gate(sid, gates)
            shown.add(sid)
        print(f"{row['id']} [{row['state']}] {row['question']}\n  Cases: {row['case_ids']}")
        if brief:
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
    base = Snapshot(root, baseline)
    digest, revision, previous, _ = base.plan()
    print(f"Baseline plan {revision} | {base.source}\nArchitecture + register SHA-256: {digest}")
    reopened = [sid for sid, (state, _, _) in gates.items()
                if previous[sid][0] == "accepted" and state in {"open", "blocked"}]
    print(f"Previously accepted slices now open or blocked: {len(reopened)}")
    for sid in reopened:
        show_gate(sid, gates)


@dataclass(frozen=True)
class Improvement:
    task: str
    links: str
    ids: frozenset[str]
    outstanding: str
    status: str


def read_improvements(text):
    """Read explicit row statuses or historical range summaries, never task prose."""
    statuses = None
    tasks = {}
    inline_status = False
    in_summary = False
    legacy = False
    for line in text.splitlines():
        if not line.startswith("|"):
            in_summary = False
            continue
        cells = [s.strip() for s in line.strip("|").split("|")]
        if cells[0] == "ID":
            inline_status = cells[1:2] == ["Status"]
            if inline_status and statuses is None:
                statuses = {}
            legacy = cells[1:] == ["Owning case IDs", "Matrix task", "Disposition"]
        elif cells[:2] == ["Status", "Recommendations"]:
            if statuses is not None:
                raise ValueError("Duplicate implementation summary")
            statuses = {}
            in_summary = True
        elif in_summary and not cells[0].startswith("-"):
            if len(cells) != 3 or not all(cells):
                raise ValueError(f"Malformed implementation status: {line}")
            for part in cells[1].split(","):
                match = re.fullmatch(r"MI-(\d{3})(?:\s*[-–]\s*(?:MI-)?(\d{3}))?", part.strip())
                if not match or (match[2] and match[2] < match[1]):
                    raise ValueError(f"Invalid improvement range: {part}")
                for number in range(int(match[1]), int(match[2] or match[1]) + 1):
                    key = f"MI-{number:03}"
                    if key in statuses:
                        raise ValueError(f"Duplicate implementation status for {key}")
                    statuses[key] = cells[0]
        elif cells[0].startswith("`MI-"):
            if not re.fullmatch(r"`MI-\d{3}`", cells[0]) or len(cells) != (5 if inline_status else 4) or not all(cells):
                raise ValueError(f"Malformed improvement row: {line}")
            key = cells[0].strip("`")
            if key in tasks:
                raise ValueError(f"Duplicate improvement ID {key}")
            if inline_status:
                status = cells.pop(1)
                if status not in {"Implemented", "Partial", "Planned"}:
                    raise ValueError(f"Unknown implementation status for {key}: {status}")
                if key in statuses:
                    raise ValueError(f"Duplicate implementation status for {key}")
                statuses[key] = status
            task, links, outstanding = cells[1:]
            if legacy:
                task, links = links, task.replace(", ", "<br>")
            tasks[key] = task, links, outstanding
    if statuses is not None and statuses.keys() != tasks.keys():
        raise ValueError(f"Implementation status and ledger IDs differ: {sorted(statuses.keys() ^ tasks.keys())}")
    result = {}
    for key, (task, links, outstanding) in tasks.items():
        ids = re.findall(r"`(Q\d{3}|S\d\d-[\w-]+)`", links)
        if not ids or len(ids) != len(links.split("<br>")) or len(ids) != len(set(ids)):
            raise ValueError(f"Check linked IDs for {key}")
        status = statuses[key] if statuses is not None else "unrecorded"
        result[key] = Improvement(task, links, frozenset(ids), outstanding, status)
    return result


def show_improvement(key, item):
    print(f"{key} [{item.status}] {item.task}")
    print(f"  Links: {item.links.replace('<br>', ', ')}\n  Outstanding: {item.outstanding}")


def read_deviations(register):
    rows = csv.DictReader(io.StringIO(register), delimiter="\t", strict=True)
    required = {"id", "case_id", "review_status"}
    headers = rows.fieldnames or []
    if not required.issubset(headers) or len(headers) != len(set(headers)):
        raise ValueError("Missing or repeated deviation headers")
    deviations = {}
    for row in rows:
        if None in row or None in row.values() or not all(row[key].strip() for key in required):
            raise ValueError(f"Malformed deviation row {rows.line_num}")
        key = row["id"]
        if key in deviations:
            raise ValueError(f"Duplicate deviation ID {key}")
        deviations[key] = row
    if not deviations:
        raise ValueError("Empty deviation register")
    return deviations


def scoped_review(snapshot, row):
    """Only acknowledge an explicit, ID-specific disposition linked by the register."""
    paths = {path.strip() for path in row.get("evidence", "").split(";")}
    cited = paths.intersection(re.findall(r"\bevidence/[\w./-]+\.md\b", row["review_status"]))
    if len(cited) != 1:
        return None
    path = cited.pop()
    if ".." in Path(path).parts:
        return None
    raw = snapshot.read(path, optional=True)
    if raw is None:
        return None
    text = raw.decode("utf-8-sig")
    decision = f"approve `{row['id']}` as a scoped compatibility improvement."
    if re.findall(r"^\*\*Disposition:\*\* (.+)$", text, re.M) != [decision]:
        return None
    candidate = re.findall(r"^\*\*Candidate reviewed:\*\* `([0-9a-f]{40})`$", text, re.M)
    reviewer = re.findall(r"^\*\*Independent reviewer:\*\* (\S.*)$", text, re.M)
    date = re.findall(r"^\*\*Review date:\*\* (\d{4}-\d\d-\d\d)$", text, re.M)
    if len(candidate) == len(reviewer) == len(date) == 1:
        return f"{path} | {candidate[0]} | {reviewer[0]} | {date[0]}"
    return None


# A pending request or open slice in the same paragraph need not be a pending review.
PENDING_REVIEW = re.compile(
    r"\b(?:review|approval|disposition|adjudication)\b(?: and [^.;]{1,90}?)? "
    r"(?:remains? |is |still )?(?:pending|open|missing)\b"
    r"|\b(?:pending|awaiting|needs?)\s+(?:an? )?(?:independent )?(?:\w+ ){0,4}"
    r"(?:review|approval|decision|disposition)\b", re.I)


def disposition(snapshot, row):
    status = row["review_status"]
    if status.startswith("Superseded observation"):
        return "Superseded observation", status.split(".")[0]
    if status.startswith("Approved scoped compatibility improvement"):
        record = scoped_review(snapshot, row)
        conflict = PENDING_REVIEW.search(status) or re.search(r"\b(revoked|reopened|withdrawn)\b", status, re.I)
        if record and not conflict:
            return "Scoped approval", record
        return "Manual review", "Scoped disposition unavailable or inconsistent at this revision"
    if PENDING_REVIEW.search(status):
        return "Pending review", ""
    if re.search(r"\b(?:coverage|qualification|replay|comparison|acceptance)\b[^.;]{0,40}\b(?:pending|open)\b",
                 status, re.I):
        return "Outstanding qualification", ""
    return "Manual review", ""


def show_pending(snapshot):
    raw = snapshot.read(DEVIATIONS)
    rows = read_deviations(raw.decode("utf-8-sig"))
    groups = {}
    for row in rows.values():
        label, note = disposition(snapshot, row)
        entry = f"{row['id']} | {row['case_id']}"
        groups.setdefault(label, []).append(entry + (f" | {note}" if note else ""))
    print(f"Deviations | {snapshot.source}\nDeviation register SHA-256: {hashlib.sha256(raw).hexdigest()}")
    print(f"Pending review signals: {len(groups.get('Pending review', []))} of {len(rows)}")
    for label, entries in groups.items():
        print(f"{label} ({len(entries)})")
        for entry in entries:
            print(entry)
    print("Inspect uncertain records separately. Check qualification and acceptance independently.")


def show_focus(snapshot, focus, gates, questions):
    if focus in gates:
        show_gate(focus, gates)
        selected = [row for row in questions.values() if row["gate"] == focus]
        if not selected:
            print("No first-gate questions here. Check the exit criteria for integration reruns.")
        show_questions(selected, gates, brief=True)
        return

    raw = snapshot.read(LEDGER, optional=True)
    items = read_improvements(raw.decode("utf-8-sig")) if raw is not None else {}
    raw = snapshot.read(DEVIATIONS, optional=True)
    deviations = read_deviations(raw.decode("utf-8-sig")) if raw is not None else {}
    # Expand only the requested links. A shared case must not pull sibling
    # questions into a direct question query, or unrelated tasks into an MI.
    refs = items[focus].ids if focus in items else {focus}
    cases = set(refs)
    if focus in questions:
        cases.update(questions[focus]["case_ids"].split(","))
    related = {}
    for key, row in deviations.items():
        if key in refs or cases.intersection(row["case_id"].upper().split(",")):
            related[key] = row
    if focus not in questions:
        for key in refs.intersection(deviations):
            cases.update(deviations[key]["case_id"].upper().split(","))
    selected = [row for key, row in questions.items()
                if key in refs or (focus not in questions and cases.intersection(row["case_ids"].split(",")))]
    linked_ids = cases | related.keys()
    matches = {key: item for key, item in items.items()
               if key == focus or (focus not in items and item.ids.intersection(linked_ids))}
    if not (selected or related or matches):
        raise ValueError(f"No slice, question, case, deviation or improvement {focus}. Check the specialist inventories.")
    for key, item in matches.items():
        show_improvement(key, item)
    for key, row in related.items():
        label, note = disposition(snapshot, row)
        print(f"Deviation {key} [{label}] | {row['case_id']} | {row.get('field', '')}")
        if note:
            print(f"  {note}")
        if key == focus:
            print(f"  Register: {row['review_status']}")
            for field in ("implementation", "regression", "evidence"):
                if row.get(field):
                    print(f"  {field.title()}: {row[field]}")
    show_questions(selected, gates)
    if not selected:
        print("No owning question found in this register. Check the linked specialist evidence.")


def report(args):
    snapshot = Snapshot(args.root, args.ref)
    if args.pending_deviations:
        show_pending(snapshot)
        return
    if args.improvements:
        raw = snapshot.read(LEDGER)
        items = read_improvements(raw.decode("utf-8-sig"))
        if not items:
            raise ValueError("No MI rows in this revision's improvement ledger")
        print(f"Improvements | {snapshot.source}\nLedger SHA-256: {hashlib.sha256(raw).hexdigest()}")
        counts = Counter(item.status for item in items.values())
        print(f"Recommendations: {len(items)} | " + " | ".join(f"{k}: {v}" for k, v in counts.items()))
        for key, item in items.items():
            show_improvement(key, item)
        print("Implementation status alone gives no qualification or acceptance credit.")
        return
    digest, rev, gates, questions = snapshot.plan()
    first = next((s for s in gates if gates[s][0] != "accepted"), None)
    print(f"Plan {rev} | {snapshot.source}\nArchitecture + register SHA-256: {digest}")
    print(f"First unaccepted: {first or 'none listed'} | {len(questions)} questions in register")
    if args.open_questions:
        unresolved = [row for row in questions.values() if row["state"] != "resolved"]
        print(f"Open or disputed questions: {len(unresolved)}")
        for row in unresolved:
            print(f"{row['gate']} {row['id']} [{row['state']}] {row['question']} | {row['case_ids']}")
    elif args.reopened_slices:
        show_reopened(snapshot.root, args.reopened_slices, gates)
    else:
        show_focus(snapshot, (args.focus or first or "S15").upper(), gates, questions)
    print("Planning metadata only. Verify acceptance records, source and run evidence separately.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    selector = parser.add_mutually_exclusive_group()
    selector.add_argument("focus", nargs="?", help="Slice, question, case, deviation or MI identifier")
    selector.add_argument("--improvements", action="store_true", help="List implementation status and outstanding checks")
    selector.add_argument("--open-questions", action="store_true", help="List open and disputed questions")
    selector.add_argument("--reopened-slices", metavar="BASE_REF",
                          help="Show slices accepted at BASE_REF and now open or blocked")
    selector.add_argument("--pending-deviations", action="store_true",
                          help="Group review signals and show recorded scoped dispositions separately")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Project root, default current directory")
    parser.add_argument("--ref", help="Resolve a local Git revision once, otherwise read working files")
    try:
        report(parser.parse_args())
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"Plan inspection failed: {error}\n")
