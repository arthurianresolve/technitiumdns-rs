#!/usr/bin/env python3
"""Compare independent original CacheZoneManager ECS selection captures."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path

from compare_policy_lists import read_capture, require


CONTROLS = (
    "selected address changed",
    "stored scope removed",
    "query ECS changed",
    "loaded assembly digest changed",
    "reused process",
)
ROOT = Path(__file__).resolve().parents[2]


def expected_entries(scenario):
    return sorted(
        (
            {
                "scope": str(ipaddress.ip_network(f'{entry["address"]}/{entry["scope"]}', strict=False)),
                "address": entry["answer"],
                "expired": False,
            }
            for entry in scenario["entries"]
        ),
        key=lambda row: row["scope"],
    )


def validate_rows(rows, inputs):
    scenarios = inputs["scenarios"]
    require(len(rows) == len(scenarios), "ECS scenario membership differs")
    comparisons = []
    for offset, (row, scenario) in enumerate(zip(rows, scenarios, strict=True)):
        client = ipaddress.ip_address(scenario["query"]["address"])
        source = scenario["query"]["source"]
        family = f"IPv{client.version}"
        require(
            row["id"] == scenario["id"]
            and row["query_id"] == inputs["first_id"] + offset
            and row["query_address"] == str(client)
            and row["query_source"] == source
            and row["query_ecs"] == f"[{family} {source} 0 {client}]",
            "query ECS changed",
        )
        expected = expected_entries(scenario)
        require(row["entries"] == expected, "stored scope differs from pinned input")
        require(all(entry["expired"] is False for entry in row["entries"]), "stored ECS entry expired")
        matching = [
            entry for entry in expected
            if client in ipaddress.ip_network(entry["scope"])
            and ipaddress.ip_network(entry["scope"]).prefixlen <= source
        ]
        require(matching, "ECS fixture has no eligible covering entry")
        original_choice = min(matching, key=lambda entry: ipaddress.ip_network(entry["scope"]).prefixlen)
        standard_choice = max(matching, key=lambda entry: ipaddress.ip_network(entry["scope"]).prefixlen)
        require(
            row["selected_address"] == original_choice["address"]
            and row["selected_scope"] == ipaddress.ip_network(original_choice["scope"]).prefixlen
            and type(row["selected_ttl"]) is int
            and row["selected_ttl"] == inputs["ttl"],
            "selected address, scope or TTL differs from pinned source path",
        )
        comparisons.append({
            "id": scenario["id"],
            "original_address": row["selected_address"],
            "original_scope": row["selected_scope"],
            "rfc_address": standard_choice["address"],
            "rfc_scope": ipaddress.ip_network(standard_choice["scope"]).prefixlen,
            "deviation": original_choice["address"] != standard_choice["address"],
        })
    return comparisons


def validate_provenance(provenance, inputs, path="CacheZoneManager.CacheResponse/Query"):
    require(
        provenance["culture"] == "en-US"
        and provenance["runtime"] == "10.0.16"
        and provenance["case_id"] == inputs["case"] == "S05-ECS-001"
        and provenance["path"] == path
        and {entry["identity"].split(",")[0] for entry in provenance["assemblies"]}
        == {"DnsServerCore", "TechnitiumLibrary.Net", "DnsServerCore.ApplicationCommon"},
        "ECS capture identity differs",
    )
    build = json.loads((ROOT / "evidence/s00/review-2026-12-15/reproduction.json").read_text())
    common = json.loads((ROOT / "evidence/s04/core-wire-reference.json").read_text())
    expected_hashes = dict(build["build_sha256"])
    expected_hashes["DnsServerCore.ApplicationCommon"] = next(
        assembly["sha256"] for assembly in common["provenance"]["assemblies"]
        if assembly["identity"].startswith("DnsServerCore.ApplicationCommon, ")
    )
    require(
        all(
            assembly["sha256"] == expected_hashes[assembly["identity"].split(",")[0]]
            for assembly in provenance["assemblies"]
        ),
        "ECS loaded assembly digest differs",
    )


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(
        type(left["process"]) is int and type(right["process"]) is int
        and left["process"] > 0 and right["process"] > 0
        and left["process"] != right["process"],
        "capture did not use independent processes",
    )
    provenance = {key: value for key, value in left.items() if key != "process"}
    other_provenance = {key: value for key, value in right.items() if key != "process"}
    validate_provenance(provenance, inputs)
    validate_provenance(other_provenance, inputs)
    require(provenance == other_provenance,
            "ECS capture provenance differs")
    comparisons = validate_rows(first_rows, inputs)
    require(validate_rows(second_rows, inputs) == comparisons, "ECS second run differs")
    require(first_rows == second_rows, "independent ECS observations differ")
    return {"provenance": provenance, "rows": first_rows, "comparisons": comparisons}


def validate_reference(report, inputs):
    validate_provenance(report["provenance"], inputs)
    comparisons = validate_rows(report["rows"], inputs)
    require(report["comparisons"] == comparisons, "stored ECS comparison differs")
    require(report["input_sha256"] == hashlib.sha256(
        (ROOT / "evidence/s05/resolver-ecs-inputs.json").read_bytes()).hexdigest(),
        "stored ECS input digest differs",
    )
    require(report["controls_rejected"] == list(CONTROLS), "stored ECS controls differ")


def negative_controls(first, second, inputs):
    changed_answer = copy.deepcopy(second)
    changed_answer[1][0]["selected_address"] = "192.0.2.99"
    missing_entry = copy.deepcopy(second)
    missing_entry[1][0]["entries"].pop()
    changed_ecs = copy.deepcopy(second)
    changed_ecs[1][0]["query_source"] = 16
    changed_assembly_a = copy.deepcopy(first)
    changed_assembly_b = copy.deepcopy(second)
    for changed in (changed_assembly_a, changed_assembly_b):
        changed[0]["assemblies"][0]["sha256"] = "0" * 64
    for label, pair, message in zip(
        CONTROLS,
        ((first, changed_answer), (first, missing_entry), (first, changed_ecs),
         (changed_assembly_a, changed_assembly_b), (first, first)),
        ("selected address, scope or TTL differs", "stored scope differs", "query ECS changed",
         "loaded assembly digest differs", "independent processes"),
        strict=True,
    ):
        try:
            compare(*pair, inputs)
        except ValueError as error:
            require(message in str(error), f"ECS control failed for the wrong reason: {error}")
        else:
            raise ValueError(f"ECS negative control accepted: {label}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("inputs", type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f"reference-{capture}.jsonl") for capture in ("a", "b")]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    result = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    result["input_sha256"] = hashlib.sha256(input_bytes).hexdigest()
    result["controls_rejected"] = list(CONTROLS)
    (args.run / "resolver-ecs-comparison.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"{len(result['rows'])} ECS cache cases agreed in processes {first[0]['process']} and {second[0]['process']}")
    print(f"{sum(row['deviation'] for row in result['comparisons'])} original/RFC differences; {len(CONTROLS)} controls rejected")


if __name__ == "__main__":
    main()
