#!/usr/bin/env python3
"""Compare independent original shadow-ECS cache view captures."""

import argparse
import copy
import hashlib
import json
from pathlib import Path

from compare_policy_lists import read_capture, require
from compare_resolver_ecs import ROOT, validate_provenance


CONTROLS = (
    "cross-view answer changed",
    "unprimed view gained an answer",
    "private marker became public ECS",
    "stored view removed",
    "loaded assembly digest changed",
    "reused process",
)


def validate_rows(rows, inputs):
    require(len(rows) == len(inputs["queries"]) == 5, "ECS view case membership differs")
    primes = inputs["prime"]
    require(len(primes) == 2 and len({prime["marker"] for prime in primes}) == 2,
            "ECS view fixture must prime two distinct markers")
    entries = sorted(({
        "marker": prime["marker"], "address": prime["answer"], "expired": False,
    } for prime in primes), key=lambda entry: entry["marker"])
    answers = {prime["marker"]: prime["answer"] for prime in primes}
    for offset, (row, query) in enumerate(zip(rows, inputs["queries"], strict=True)):
        marker = query["marker"]
        expected_answer = answers.get(marker)
        require(row["id"] == query["id"] and row["query_id"] == inputs["first_id"] + offset,
                "ECS view query identity differs")
        require(row["shadow_marker"] == marker
                and row["shadow_prefix"] == (query["prefix"] if marker is not None else None)
                and row["shadow_advanced"] is (marker is not None),
                "ECS shadow view marker differs")
        require(row["request_public_ecs"] is None and row["response_public_ecs"] is None,
                "private ECS view marker leaked to public EDNS")
        require(row["entries"] == entries, "stored ECS view entries differ")
        require(row["selected_address"] == expected_answer
                and row["selected_ttl"] == (inputs["ttl"] if expected_answer else None),
                "ECS view selected answer or TTL differs")
    return [row["id"] for row in rows]


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left["process"]) is int and type(right["process"]) is int
            and left["process"] > 0 and right["process"] > 0 and left["process"] != right["process"],
            "ECS view capture did not use independent processes")
    provenance = {key: value for key, value in left.items() if key != "process"}
    other_provenance = {key: value for key, value in right.items() if key != "process"}
    validate_provenance(provenance, inputs, "CacheZoneManager.CacheResponse/Query shadow ECS")
    validate_provenance(other_provenance, inputs, "CacheZoneManager.CacheResponse/Query shadow ECS")
    require(provenance == other_provenance, "ECS view provenance differs")
    require(validate_rows(first_rows, inputs) == validate_rows(second_rows, inputs),
            "ECS view case identity differs between processes")
    require(first_rows == second_rows, "independent ECS view observations differ")
    return {"provenance": provenance, "rows": first_rows}


def negative_controls(first, second, inputs):
    cross_view = copy.deepcopy(second)
    cross_view[1][1]["selected_address"] = "192.0.2.41"
    false_hit = copy.deepcopy(second)
    false_hit[1][3]["selected_address"] = "192.0.2.41"
    public_marker = copy.deepcopy(second)
    public_marker[1][0]["request_public_ecs"] = "[IPv4 32 32 127.0.0.31]"
    missing_entry = copy.deepcopy(second)
    missing_entry[1][0]["entries"].pop()
    bad_digest_a, bad_digest_b = copy.deepcopy(first), copy.deepcopy(second)
    for bad in (bad_digest_a, bad_digest_b):
        bad[0]["assemblies"][0]["sha256"] = "0" * 64
    for label, pair, expected in zip(
        CONTROLS,
        ((first, cross_view), (first, false_hit), (first, public_marker),
         (first, missing_entry), (bad_digest_a, bad_digest_b), (first, first)),
        ("selected answer or TTL", "selected answer or TTL", "leaked to public EDNS",
         "stored ECS view entries", "loaded assembly digest", "independent processes"),
        strict=True,
    ):
        try:
            compare(*pair, inputs)
        except ValueError as error:
            require(expected in str(error), f"ECS view control failed for the wrong reason: {error}")
        else:
            raise ValueError(f"ECS view control accepted: {label}")


def validate_reference(report, inputs):
    validate_provenance(report["provenance"], inputs, "CacheZoneManager.CacheResponse/Query shadow ECS")
    validate_rows(report["rows"], inputs)
    require(report["controls_rejected"] == list(CONTROLS), "stored ECS view controls differ")
    require(report["input_sha256"] == hashlib.sha256(
        (ROOT / "evidence/s05/resolver-ecs-views-inputs.json").read_bytes()).hexdigest(),
        "stored ECS view input digest differs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("inputs", type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f"reference-{capture}.jsonl") for capture in ("a", "b")]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    report = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    report["input_sha256"] = hashlib.sha256(input_bytes).hexdigest()
    report["controls_rejected"] = list(CONTROLS)
    (args.run / "resolver-ecs-views-comparison.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{len(report['rows'])} ECS shadow-view cases agreed in processes {first[0]['process']} and {second[0]['process']}")
    print(f"{len(CONTROLS)} controls rejected; neither request nor reply carried public ECS")


if __name__ == "__main__":
    main()
