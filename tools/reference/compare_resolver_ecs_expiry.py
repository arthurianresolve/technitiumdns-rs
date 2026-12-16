#!/usr/bin/env python3
"""Compare independent original ECS cache expiry captures."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path

from compare_policy_lists import read_capture, require
from compare_resolver_ecs import ROOT, expected_entries, validate_provenance


CONTROLS = (
    "selected address changed",
    "expired state changed",
    "stored scope removed",
    "loaded assembly digest changed",
    "reused process",
)


def validate_rows(rows, inputs):
    require(len(rows) == len(inputs["scenarios"]) == 2, "ECS expiry case membership differs")
    comparisons = []
    for offset, (row, scenario) in enumerate(zip(rows, inputs["scenarios"], strict=True)):
        client = ipaddress.ip_address(scenario["query"]["address"])
        source = scenario["query"]["source"]
        require(
            row["id"] == scenario["id"]
            and row["query_id"] == inputs["first_id"] + offset
            and row["query_address"] == str(client)
            and row["query_source"] == source
            and row["query_ecs"] == f"[IPv{client.version} {source} 0 {client}]",
            "ECS expiry query differs",
        )
        expected = expected_entries(scenario)
        expired = scenario["expire_answer"]
        require(sum(entry["address"] == expired for entry in expected) == 1,
                "ECS expiry fixture must identify one stored record")
        for entry in expected:
            entry["expired"] = entry["address"] == expired
        require(row["entries"] == expected, "stored ECS scope or expiry differs")
        covering = [
            entry for entry in expected
            if client in ipaddress.ip_network(entry["scope"])
            and ipaddress.ip_network(entry["scope"]).prefixlen <= source
        ]
        require(len(covering) == 2, "ECS expiry fixture has no two covering scopes")
        original_first = min(covering, key=lambda entry: ipaddress.ip_network(entry["scope"]).prefixlen)
        live = [entry for entry in covering if not entry["expired"]]
        require(len(live) == 1, "ECS expiry fixture has no single live scope")
        original = None if original_first["expired"] else original_first
        intended = live[0]
        require(
            row["selected_address"] == (original["address"] if original else None)
            and row["selected_scope"] == (
                ipaddress.ip_network(original["scope"]).prefixlen if original else None
            )
            and row["selected_ttl"] == (inputs["ttl"] if original else None),
            "ECS expiry selected address, scope or TTL differs",
        )
        comparisons.append({
            "id": scenario["id"],
            "original_address": row["selected_address"],
            "original_scope": row["selected_scope"],
            "rfc_address": intended["address"],
            "rfc_scope": ipaddress.ip_network(intended["scope"]).prefixlen,
            "deviation": original is None,
        })
    return comparisons


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left["process"]) is int and type(right["process"]) is int
            and left["process"] > 0 and right["process"] > 0 and left["process"] != right["process"],
            "ECS expiry capture did not use independent processes")
    provenance = {key: value for key, value in left.items() if key != "process"}
    other_provenance = {key: value for key, value in right.items() if key != "process"}
    validate_provenance(provenance, inputs)
    validate_provenance(other_provenance, inputs)
    require(provenance == other_provenance,
            "ECS expiry provenance differs")
    comparisons = validate_rows(first_rows, inputs)
    require(validate_rows(second_rows, inputs) == comparisons, "ECS expiry second run differs")
    require(first_rows == second_rows, "independent ECS expiry observations differ")
    return {"provenance": provenance, "rows": first_rows, "comparisons": comparisons}


def negative_controls(first, second, inputs):
    changed_answer = copy.deepcopy(second)
    changed_answer[1][1]["selected_address"] = "192.0.2.99"
    changed_expiry = copy.deepcopy(second)
    changed_expiry[1][0]["entries"][0]["expired"] = False
    removed_scope = copy.deepcopy(second)
    removed_scope[1][0]["entries"].pop()
    changed_digest = copy.deepcopy(second)
    changed_digest[0]["assemblies"][0]["sha256"] = "0" * 64
    for label, faulty, expected in zip(
        CONTROLS,
        (changed_answer, changed_expiry, removed_scope, changed_digest, first),
        ("selected address", "stored ECS scope or expiry", "stored ECS scope or expiry",
         "loaded assembly digest", "independent processes"),
        strict=True,
    ):
        try:
            compare(first, faulty, inputs)
        except ValueError as error:
            require(expected in str(error), f"ECS expiry control failed for the wrong reason: {error}")
        else:
            raise ValueError(f"ECS expiry control accepted: {label}")


def validate_reference(report, inputs):
    validate_provenance(report["provenance"], inputs)
    require(validate_rows(report["rows"], inputs) == report["comparisons"],
            "stored ECS expiry comparison differs")
    require(report["controls_rejected"] == list(CONTROLS), "stored ECS expiry controls differ")
    require(report["input_sha256"] == hashlib.sha256(
        (ROOT / "evidence/s05/resolver-ecs-expiry-inputs.json").read_bytes()).hexdigest(),
        "stored ECS expiry input digest differs")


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
    (args.run / "resolver-ecs-expiry-comparison.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{len(report['rows'])} ECS expiry cases agreed in processes {first[0]['process']} and {second[0]['process']}")
    print(f"{sum(row['deviation'] for row in report['comparisons'])} original/RFC differences; {len(CONTROLS)} controls rejected")


if __name__ == "__main__":
    main()
