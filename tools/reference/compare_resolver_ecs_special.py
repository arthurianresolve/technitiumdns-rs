#!/usr/bin/env python3
"""Compare original cache handling of ECS exact-source entries."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path

from compare_policy_lists import read_capture, require
from compare_resolver_ecs import ROOT, validate_provenance


CONTROLS = (
    "selected address changed",
    "stored scope removed",
    "query source changed",
    "loaded assembly digest changed",
    "reused process",
)


def stored_network(entry):
    prefix = min(entry["source"], entry["scope"])
    return ipaddress.ip_network(f'{entry["address"]}/{prefix}', strict=False)


def original_network_text(network):
    return str(network.network_address) if network.prefixlen == network.max_prefixlen else str(network)


def validate_rows(rows, inputs):
    require(len(rows) == len(inputs["scenarios"]) == 5, "ECS special case membership differs")
    require(inputs["max_source"] == 32, "ECS special maximum source differs")
    comparisons = []
    for offset, (row, scenario) in enumerate(zip(rows, inputs["scenarios"], strict=True)):
        client = ipaddress.ip_address(scenario["query"]["address"])
        query_source = scenario["query"]["source"]
        require(row["id"] == scenario["id"] and row["query_id"] == inputs["first_id"] + offset
                and row["query_address"] == str(client) and row["query_source"] == query_source
                and row["query_ecs"] == f"[IPv{client.version} {query_source} 0 {client}]",
                "ECS special query source differs")
        expected_entries = sorted(({
            "scope": original_network_text(stored_network(entry)),
            "address": entry["answer"], "expired": False,
        } for entry in scenario["entries"]), key=lambda entry: entry["scope"])
        require(row["entries"] == expected_entries, "ECS special stored scope differs")
        matching_original = [
            entry for entry in scenario["entries"]
            if stored_network(entry).prefixlen <= query_source and client in stored_network(entry)
        ]
        original = min(matching_original, key=lambda entry: stored_network(entry).prefixlen) \
            if matching_original else None
        require(row["selected_address"] == (original["answer"] if original else None)
                and row["selected_scope"] == (stored_network(original).prefixlen if original else None)
                and row["selected_ttl"] == (inputs["ttl"] if original else None),
                "ECS special selected answer, scope or TTL differs")
        covering = [
            entry for entry in scenario["entries"]
            if (entry["scope"] <= entry["source"] or entry["source"] == inputs["max_source"])
            and client in stored_network(entry)
        ]
        exact = [
            entry for entry in scenario["entries"]
            if entry["scope"] > entry["source"] and entry["source"] < inputs["max_source"]
            and query_source == entry["source"] and client in stored_network(entry)
        ]
        eligible = covering if covering else exact
        standard = max(eligible, key=lambda entry: stored_network(entry).prefixlen) if eligible else None
        comparisons.append({
            "id": scenario["id"],
            "original_address": row["selected_address"],
            "original_response_scope": row["selected_scope"],
            "rfc_address": standard["answer"] if standard else None,
            "rfc_storage_prefix": stored_network(standard).prefixlen if standard else None,
            "rfc_response_scope": standard["scope"] if standard else None,
            "selection_deviation": (original["answer"] if original else None) != (
                standard["answer"] if standard else None),
            "response_scope_deviation": standard is not None and row["selected_scope"] != standard["scope"],
        })
    return comparisons


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left["process"]) is int and type(right["process"]) is int
            and left["process"] > 0 and right["process"] > 0 and left["process"] != right["process"],
            "ECS special capture did not use independent processes")
    provenance = {key: value for key, value in left.items() if key != "process"}
    other_provenance = {key: value for key, value in right.items() if key != "process"}
    validate_provenance(provenance, inputs)
    validate_provenance(other_provenance, inputs)
    require(provenance["max_source"] == other_provenance["max_source"] == inputs["max_source"],
            "ECS special configured maximum differs")
    require(provenance == other_provenance, "ECS special provenance differs")
    comparisons = validate_rows(first_rows, inputs)
    require(validate_rows(second_rows, inputs) == comparisons, "ECS special second run differs")
    require(first_rows == second_rows, "independent ECS special observations differ")
    return {"provenance": provenance, "rows": first_rows, "comparisons": comparisons}


def negative_controls(first, second, inputs):
    changed_answer = copy.deepcopy(second)
    changed_answer[1][0]["selected_address"] = "192.0.2.99"
    missing_scope = copy.deepcopy(second)
    missing_scope[1][0]["entries"].pop()
    changed_source = copy.deepcopy(second)
    changed_source[1][0]["query_source"] = 25
    bad_digest_a, bad_digest_b = copy.deepcopy(first), copy.deepcopy(second)
    for bad in (bad_digest_a, bad_digest_b):
        bad[0]["assemblies"][0]["sha256"] = "0" * 64
    for label, pair, expected in zip(
        CONTROLS,
        ((first, changed_answer), (first, missing_scope), (first, changed_source),
         (bad_digest_a, bad_digest_b), (first, first)),
        ("selected answer", "stored scope differs", "query source differs",
         "loaded assembly digest", "independent processes"),
        strict=True,
    ):
        try:
            compare(*pair, inputs)
        except ValueError as error:
            require(expected in str(error), f"ECS special control failed for the wrong reason: {error}")
        else:
            raise ValueError(f"ECS special control accepted: {label}")


def validate_reference(report, inputs):
    validate_provenance(report["provenance"], inputs)
    require(report["provenance"]["max_source"] == inputs["max_source"],
            "stored ECS special maximum differs")
    require(validate_rows(report["rows"], inputs) == report["comparisons"],
            "stored ECS special comparison differs")
    require(report["controls_rejected"] == list(CONTROLS), "stored ECS special controls differ")
    require(report["input_sha256"] == hashlib.sha256(
        (ROOT / "evidence/s05/resolver-ecs-special-inputs.json").read_bytes()).hexdigest(),
        "stored ECS special input digest differs")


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
    (args.run / "resolver-ecs-special-comparison.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{len(report['rows'])} ECS special cases agreed in processes {first[0]['process']} and {second[0]['process']}")
    print(f"{sum(row['selection_deviation'] for row in report['comparisons'])} selection differences; "
          f"{sum(row['response_scope_deviation'] for row in report['comparisons'])} response-scope differences; "
          f"{len(CONTROLS)} controls rejected")


if __name__ == "__main__":
    main()
