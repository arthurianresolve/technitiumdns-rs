"""Check the migration guides and their local evidence references offline."""

import argparse
import csv
import json
import re
import subprocess
from functools import cache
from pathlib import Path
from urllib.parse import unquote, urlsplit

from reference import compat_deviations

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "technitiumdns-rs"
QUESTIONS = PLAN / "Technitium-Rust-Behaviour-Questions.tsv"


def register(text, key):
    rows = {}
    reader = csv.DictReader(text.splitlines(), delimiter="\t", quoting=csv.QUOTE_NONE)
    for row in reader:
        if None in row or not all(row.values()) or not row.get(key) or row[key] in rows:
            raise ValueError(f"missing field or duplicate {key} at row {reader.line_num}")
        rows[row[key]] = row
    if not rows:
        raise ValueError(f"empty {key} register")
    return rows


def check_revisions(previous, current):
    for identifier, old in previous.items():
        new = current.get(identifier)
        if new is None:
            raise ValueError(f"removed stable question {identifier}")
        if old != new and int(new["revision"]) <= int(old["revision"]):
            raise ValueError(f"{identifier} changed without increasing its revision")


@cache
def anchors(path):
    """Match the ATX headings and explicit anchors used in the project guides."""
    text = path.read_text()
    names = set(re.findall(r'(?:id|name)="([^"]+)"', text))
    for title in re.findall(r"^#+[ \t]+(.+)$", text, re.M):
        title = re.sub(r"\[([^]]+)\]\([^)]+\)", r"\1", title)
        slug = re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-")
        name, suffix = slug, 0
        while name in names:
            suffix += 1
            name = f"{slug}-{suffix}"
        names.add(name)
    return names


def check_link(source, ref):
    url = urlsplit(ref)
    if url.scheme or url.netloc:
        return
    target = (source.parent / unquote(url.path)).resolve() if url.path else source
    fragment = unquote(url.fragment)
    if not target.is_relative_to(ROOT) or not target.exists():
        raise ValueError(f"{source.name}: missing local target {ref}")
    if not fragment:
        return
    lines = re.fullmatch(r"L(\d+)(?:-L(\d+))?", fragment)
    if lines:
        with target.open("rb") as stream:
            if 1 <= int(lines[1]) <= int(lines[2] or lines[1]) <= sum(1 for _ in stream):
                return
    elif target.suffix == ".md" and fragment in anchors(target):
        return
    raise ValueError(f"{source.name}: missing anchor {ref}")


def check_count(text, count, label):
    if not re.search(rf"\b{count} {re.escape(label)}\b", text):
        raise ValueError(f"expected a summary of {count} {label}")


def check_cases(questions):
    by_question = {}
    for key, row in questions.items():
        cases = row["case_ids"].split(",")
        if not re.fullmatch(r"Q\d{3}", key) or not re.fullmatch(r"[1-9]\d*", row["revision"]):
            raise ValueError(f"invalid question ID or revision for {key}")
        if len(set(cases)) != len(cases) or not all(re.fullmatch(r"S\d\d-[A-Z0-9-]+", c) for c in cases):
            raise ValueError(f"{key}: invalid or repeated case ID")
        by_question[key] = set(cases)
        if row["state"] not in {"open", "disputed", "resolved"}:
            raise ValueError(f"{key}: unknown question state")
        if row["state"] == "resolved" and "-" in (row["review_ref"], row["support_ids"]):
            raise ValueError(f"{key}: resolved without evidence or review")
        if row["review_ref"] != "-":
            for ref in row["review_ref"].split(";"):
                check_link(QUESTIONS, ref)

    def cases_for(numbers):
        return set().union(*(by_question[f"Q{n:03}"] for n in numbers))

    inputs = (PLAN / "Technitium-Rust-TTL-Inputs.jsonl").read_text().splitlines()
    ids = [json.loads(line)["id"] for line in inputs]
    if len(set(ids)) != len(ids) or set(ids) != cases_for(range(2, 8)):
        raise ValueError("TTL inputs differ from Q002–Q007")
    architecture = (PLAN / "Technitium-Rust-Architecture.md").read_text()
    for guide, numbers in [
        ("DNS-Checks", [*range(21, 29), 43]),
        ("Operational-Resilience", range(29, 34)),
        ("Authority-Checks", range(34, 43)),
    ]:
        text = (PLAN / f"Technitium-Rust-{guide}.md").read_text()
        cases = cases_for(numbers)
        if guide == "DNS-Checks":
            check_count(text, len(cases), "cases to Q021–Q028 and Q043")
        elif guide == "Authority-Checks":
            check_count(text, len(cases), "Q034–Q042 cases")
        else:
            check_count(architecture, len(cases), "cases for Q029–Q033")
            check_count(architecture, len(cases - {"S05-FORWARD-004"}), "core resilience cases")
        missing = cases - set(re.findall(r"\bS\d\d-[A-Z0-9-]+", text))
        if missing:
            raise ValueError(f"{guide} missing cases {sorted(missing)}")


def check_recommendations():
    matrix = (PLAN / "Technitium-Comparative-Matrix.md").read_text()
    tracker = (PLAN / "Technitium-Material-Improvements.md").read_text()
    tasks = re.findall(r"^\| \[(MI-\d{3})\] ", matrix, re.M)
    ledger = re.findall(r"^\| `(MI-\d{3})` \|", tracker, re.M)
    # MI-073 tracks the Q046 resource report separately from the comparative tasks.
    if not tasks or len(set(ledger)) != len(ledger) or sorted(ledger) != sorted(tasks + ["MI-073"]):
        raise ValueError("duplicate or inconsistent comparative matrix and ledger IDs")
    work = re.findall(r"^\| S\d\d \|", tracker.split("## Campaign freshness")[0], re.M)
    for count, label in [(len(work), "work items"), (len(ledger), "items individually"),
                         (len(tasks), "comparative tasks")]:
        check_count(tracker, count, label)


def check(base):
    questions = register(QUESTIONS.read_text(), "id")
    if base:
        old = subprocess.check_output(
            ["git", "show", "--end-of-options", f"{base}:{QUESTIONS.relative_to(ROOT)}"], cwd=ROOT, text=True)
        check_revisions(register(old, "id"), questions)
    check_cases(questions)
    check_recommendations()
    scope = PLAN / "Technitium-Rust-Decision-Scope.tsv"
    areas = register(scope.read_text(), "area_id")
    local = 0
    for area in areas.values():
        refs = area["reference_source"].split(";")
        if not refs[0].startswith("https://"):
            local += 1
        for ref in refs:
            check_link(scope, ref)
    deviations = compat_deviations.check(ROOT)
    compat_deviations.check_adjudication(ROOT)
    for doc in [ROOT / "README.md", ROOT / "evidence/README.md", ROOT / "evidence/PLAN-HISTORY.md",
                QUESTIONS, *PLAN.glob("*.md")]:
        for ref in re.findall(r"\]\(([^ )\n]+)", doc.read_text()):
            check_link(doc, ref)
    print(f"Checked {len(questions)} questions, {deviations} deviations and {len(areas)} "
          f"decision areas ({len(areas) - local} upstream, {local} local).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", help="earlier Git revision for checking question changes")
    try:
        check(parser.parse_args().base)
    except (OSError, KeyError, ValueError, csv.Error, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Migration plan check failed: {error}\n")
