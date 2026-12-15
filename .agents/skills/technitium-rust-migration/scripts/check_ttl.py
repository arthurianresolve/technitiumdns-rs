"""Read-only validation and exact comparison for the Technitium TTL pilot."""

import argparse
import hashlib
import json
import sys
from pathlib import Path

SEED_SHA256 = "9bb3bcd56de31ec203bbcbc5804c328196ed2aefc713014fc8f505ad96e0ff1c"
U32_MAX = (1 << 32) - 1


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def read_rows(data):
    rows = []
    if data.endswith(b"\n"):
        data = data[:-1]
    for line_no, line in enumerate(data.decode("utf-8").split("\n"), 1):
        try:
            row = json.loads(line, object_pairs_hook=unique_object)
        except (ValueError, RecursionError) as err:
            raise ValueError(f"line {line_no}: invalid JSON or duplicate key") from err
        if type(row) is not dict:
            raise ValueError(f"line {line_no}: expected a JSON object")
        rows.append(row)
    return rows


def check(rows, operations, categories):
    by_id = {}
    for number, row in enumerate(rows, 1):
        case = row.get("id")
        if type(case) is not str or case not in operations:
            raise ValueError(f"line {number}: missing or unexpected ID")
        if case in by_id:
            raise ValueError(f"{case}: duplicate ID")
        field = "seconds" if operations[case] == "parse" else "text"
        if set(row) == {"id", "error"}:
            category = row["error"]
            if type(category) is not str or category not in categories:
                raise ValueError(f"{case}: unapproved error category")
        elif set(row) != {"id", field}:
            raise ValueError(f"{case}: expected only id and {field} or error")
        elif field == "seconds":
            if type(row[field]) is not int or not 0 <= row[field] <= U32_MAX:
                raise ValueError(f"{case}: seconds must be a u32")
        elif type(row[field]) is not str:
            raise ValueError(f"{case}: text must be a string")
        by_id[case] = row
    for case in operations:
        if case not in by_id:
            raise ValueError(f"{case}: missing ID")
    return by_id


def compare(reference, observed):
    for case, expected in reference.items():
        if expected != observed[case]:
            field = next(key for key in expected if key != "id")
            raise ValueError(f"{case}: {field} differs")


def controls(reference, operations, categories):
    rows = list(reference.values())
    success = next((r for r in rows if "seconds" in r), None)
    failure = next((r for r in rows if "error" in r), None)
    if success is None or failure is None:
        raise ValueError("controls need a successful parse and an observed error")

    def replace(row, change):
        return [change if item is row else item for item in rows]

    seconds = success["seconds"]
    changed = {"id": success["id"], "seconds": seconds + (1 if seconds < U32_MAX else -1)}
    case = failure["id"]
    value = {"seconds": 0} if operations[case] == "parse" else {"text": "0"}
    for label, mutated in (
        ("one second", replace(success, changed)),
        ("missing ID", rows[:-1]),
        ("duplicate ID", rows + [rows[0]]),
        ("error to value", replace(failure, {"id": case, **value})),
    ):
        try:
            compare(reference, check(mutated, operations, categories))
        except ValueError:
            continue
        raise ValueError(f"control missed: {label}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seeds", type=Path)
    parser.add_argument("reference", type=Path, nargs="?")
    parser.add_argument("observed", type=Path, nargs="?")
    parser.add_argument("--error-category", action="append", default=[],
                        help="approved mapped exception name, repeat for each")
    parser.add_argument("--controls", action="store_true", help="run four in-memory mutations")
    parser.add_argument("--reference-sha256", help="reviewed digest of exact reference bytes")
    args = parser.parse_args()
    if args.observed is None and (args.reference or args.controls or args.error_category
                                  or args.reference_sha256 is not None):
        parser.error("comparison requires both reference and observed files")
    if any(not c.strip() or c != c.strip() for c in args.error_category):
        parser.error("invalid exception category")

    data = args.seeds.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != SEED_SHA256:
        raise ValueError("seed set differs from the reviewed pilot inputs")
    operations = {row["id"]: row["operation"] for row in read_rows(data)}
    if args.observed is None:
        print(f"Inputs only: {len(operations)} pinned IDs. No outcomes compared.")
        return
    if args.reference.samefile(args.observed):
        raise ValueError("reference and observed files must be distinct")
    baseline = args.reference.read_bytes()
    digest = hashlib.sha256(baseline).hexdigest()
    if args.reference_sha256 is not None and digest != args.reference_sha256.lower():
        raise ValueError("reference SHA-256 mismatch")
    categories = set(args.error_category)
    reference = check(read_rows(baseline), operations, categories)
    observed = check(read_rows(args.observed.read_bytes()), operations, categories)
    compare(reference, observed)
    if args.controls:
        controls(reference, operations, categories)
        print("Rejected all four in-memory controls.")
    print(f"Exact matches: {len(reference)}. Reference SHA-256: {digest}")
    if args.reference_sha256 is None:
        print("No reviewed digest supplied. Equality only.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f"FAIL: {error}")
