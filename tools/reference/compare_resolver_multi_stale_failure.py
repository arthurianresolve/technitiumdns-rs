#!/usr/bin/env python3
"""Compare pinned two-target early failure and stale retry observations."""

import copy
import json
from pathlib import Path
import struct
import sys

from compare_policy_lists import require
from compare_resolver_multi_stale import answer, load, opt
from compare_resolver_views import expected_assemblies, question


CONTROLS = [
    "failed peer query removed",
    "synthetic failure changed",
    "early stale TTL changed",
    "warm stale diagnostic removed",
    "warm peer activity introduced",
    "loaded assembly digest changed",
    "process identity reused",
]


def validate(row, inputs, trial):
    name = inputs["name"]
    require(row["case_ids"] == inputs["case_ids"] == ["S05-FORWARD-002", "S05-STALE-002"]
            and row["trial"] == trial["id"]
            and row["failure_kind"] == trial["failure_kind"] == "both-servfail-early"
            and row["runtime"] == "10.0.16" and row["culture"] == "en-US"
            and row["warm_peer_query"] is False,
            "multi-stale failure case or phase differs")
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"] for item in row["assemblies"]}
    require(len(row["assemblies"]) == 4 and loaded == expected_assemblies(),
            "multi-stale failure assembly digest differs")
    client = inputs["client"].split(":", 1)[0]
    route = {
        "client": client, "shadow": f"{client}/32", "public_ecs": False,
        "routes": [{"protocol": "Udp", "endpoint": endpoint, "validation": False}
                   for endpoint in inputs["peers"]],
    }
    require(row["routes"] == [route, route, route],
            "multi-stale failure route differs")
    q = question(inputs)
    peer_ids = {}
    for phase in ("prime", "failure"):
        observed = row[f"{phase}_peer_queries"]
        require(len(observed) == 2, "multi-stale failure peer count differs")
        for index, item in enumerate(observed):
            source, port = item["source"].rsplit(":", 1)
            ident = item["query_id"]
            require(item["peer"] == index and source == "127.0.0.1"
                    and port.isdecimal() and 0 < int(port) <= 65535
                    and type(ident) is int and 0 <= ident <= 65535,
                    "multi-stale failure peer identity differs")
            expected = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 1) + q + opt()
            require(bytes.fromhex(item["query_hex"]) == expected,
                    "multi-stale failure peer query wire differs")
            peer_ids[phase, index] = ident
    prime_peer_reply = (struct.pack("!6H", peer_ids["prime", 0], 0x8180, 1, 1, 0, 1)
                        + q + answer("192.0.2.11", inputs["prime_ttl"]) + opt())
    require(bytes.fromhex(row["prime_peer_response_hex"]) == prime_peer_reply,
            "multi-stale failure prime peer reply differs")
    require(len(row["failure_peer_response_hex"]) == 2,
            "multi-stale failure reply count differs")
    for index, wire in enumerate(row["failure_peer_response_hex"]):
        expected = struct.pack("!6H", peer_ids["failure", index], 0x8182, 1, 0, 0, 1) + q + opt()
        require(bytes.fromhex(wire) == expected,
                "multi-stale synthetic failure reply differs")

    ede_text = f"{name} A IN"
    encoded = ede_text.encode()
    ede = struct.pack("!HHH", 15, len(encoded) + 2, 3) + encoded
    for offset, phase in enumerate(("prime", "failed", "warm")):
        item = row[phase]
        ident = inputs["first_id"] + offset
        query_wire = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 1) + q + opt()
        stale = phase != "prime"
        ttl = inputs["stale_reset_ttl"] if stale else inputs["prime_ttl"]
        response_wire = (struct.pack("!6H", ident, 0x8180, 1, 1, 0, 1)
                         + q + answer("192.0.2.11", ttl) + opt(ede if stale else b""))
        typed_ede = [{"code": 3, "text": ede_text}] if stale else []
        require(item["query_hex"] == query_wire.hex()
                and item["response_hex"] == response_wire.hex()
                and item["rcode"] == 0 and item["address"] == "192.0.2.11"
                and item["ttl"] == ttl and item["ede"] == typed_ede,
                f"multi-stale failure {phase} client reply differs")
        require(type(item["elapsed_ms"]) is int and 0 <= item["elapsed_ms"] < 2500,
                "multi-stale failure client timing invalid")
    require(row["failed"]["elapsed_ms"] < inputs["stale_wait_ms"],
            "multi-stale failure did not preempt the stale wait")
    return {
        "case_ids": inputs["case_ids"], "trial": trial["id"],
        "failure_kind": trial["failure_kind"], "prime_peer_queries": 2,
        "failure_peer_queries": 2, "early_stale": True,
        "stale_address": "192.0.2.11", "stale_ttl": inputs["stale_reset_ttl"],
        "stale_ede": 3, "warm_address": "192.0.2.11",
        "warm_ttl": inputs["stale_reset_ttl"], "warm_ede": 3,
        "warm_peer_queries": 0,
    }


def compare(run, inputs):
    processes = set()
    provenance = None
    trials = []
    for index, trial in enumerate(inputs["trials"]):
        values = []
        for capture in ("a", "b"):
            row = load(run, capture, index)
            pid = row["process"]
            require(type(pid) is int and pid > 0 and pid not in processes,
                    "multi-stale failure process identity reused")
            processes.add(pid)
            current = {key: row[key] for key in ("runtime", "culture", "assemblies")}
            if provenance is None:
                provenance = current
            require(current == provenance, "multi-stale failure provenance drift")
            values.append(validate(row, inputs, trial))
        require(values[0] == values[1], "multi-stale failure independent captures differ")
        trials.append(values[0])
    require(len(processes) == 2 * len(inputs["trials"]),
            "multi-stale failure process count differs")

    baseline = load(run, "a", 0)
    for label, mutate in (
        (CONTROLS[0], lambda row: row["failure_peer_queries"].pop()),
        (CONTROLS[1], lambda row: row["failure_peer_response_hex"].__setitem__(0, "00")),
        (CONTROLS[2], lambda row: row["failed"].update(ttl=30)),
        (CONTROLS[3], lambda row: row["warm"].update(ede=[])),
        (CONTROLS[4], lambda row: row.update(warm_peer_query=True)),
        (CONTROLS[5], lambda row: row["assemblies"][0].update(sha256="0" * 64)),
    ):
        changed = copy.deepcopy(baseline)
        mutate(changed)
        try:
            validate(changed, inputs, inputs["trials"][0])
        except ValueError:
            pass
        else:
            raise ValueError(f"multi-stale failure control accepted: {label}")
    changed = copy.deepcopy(load(run, "b", 0))
    changed["process"] = baseline["process"]
    try:
        require(changed["process"] != baseline["process"],
                "multi-stale failure process identity reused")
    except ValueError:
        pass
    else:
        raise ValueError("multi-stale failure process identity control accepted")
    return {"provenance": provenance, "trials": trials, "controls_rejected": CONTROLS}


def validate_reference(report, inputs):
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"]
              for item in report["provenance"]["assemblies"]}
    require(len(report["provenance"]["assemblies"]) == 4
            and loaded == expected_assemblies()
            and report["provenance"]["runtime"] == "10.0.16"
            and report["provenance"]["culture"] == "en-US",
            "multi-stale failure submitted provenance differs")
    require(report["controls_rejected"] == CONTROLS,
            "multi-stale failure submitted controls differ")
    expected = [{
        "case_ids": inputs["case_ids"], "trial": trial["id"],
        "failure_kind": trial["failure_kind"], "prime_peer_queries": 2,
        "failure_peer_queries": 2, "early_stale": True,
        "stale_address": "192.0.2.11", "stale_ttl": inputs["stale_reset_ttl"],
        "stale_ede": 3, "warm_address": "192.0.2.11",
        "warm_ttl": inputs["stale_reset_ttl"], "warm_ede": 3,
        "warm_peer_queries": 0,
    } for trial in inputs["trials"]]
    require(report["trials"] == expected,
            "multi-stale failure submitted trials differ")


if __name__ == "__main__":
    run = Path(sys.argv[1])
    inputs = json.loads(Path(sys.argv[2]).read_text())
    result = compare(run, inputs)
    output = run / "comparison.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(output)
