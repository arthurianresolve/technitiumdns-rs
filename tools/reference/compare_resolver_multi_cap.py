#!/usr/bin/env python3
"""Compare original 64/65-target route fan-out in independent processes."""

import copy
import ipaddress
import json
from pathlib import Path
import struct
import sys

from compare_policy_lists import require
from compare_resolver_views import expected_assemblies, question


CONTROLS = [
    "route endpoint changed",
    "one observed peer query removed",
    "client answer changed",
    "loaded assembly digest changed",
    "process identity reused",
]


def load(run, capture, index):
    path = run / f"{capture}-{index}" / "reference.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    require(len(rows) == 1, "missing multi-cap reference observation")
    return rows[0]


def validate(row, inputs, trial):
    targets = trial["targets"]
    require(targets in (64, 65)
            and row["case_id"] == inputs["case_id"] == "S05-FORWARD-002"
            and row["trial"] == trial["id"] and row["targets"] == targets
            and row["config_accepted"] is True and row["exception_category"] is None
            and row["runtime"] == "10.0.16" and row["culture"] == "en-US",
            "multi-cap admission or runtime differs")
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"] for item in row["assemblies"]}
    require(len(row["assemblies"]) == 4 and loaded == expected_assemblies(),
            "multi-cap loaded assembly digest differs")
    endpoints = [f'{inputs["peer_address"]}:{inputs["first_peer_port"] + i}'
                 for i in range(targets)]
    client = inputs["client"].split(":", 1)[0]
    expected_route = {
        "client": client,
        "shadow": f"{client}/32",
        "public_ecs": False,
        "routes": [{"protocol": "Udp", "endpoint": peer, "validation": False}
                   for peer in endpoints],
    }
    require(row["route"] == expected_route, "multi-cap route endpoint changed")
    queries = row["peer_queries_before_reply"]
    require(len(queries) == targets, "multi-cap observed peer query count differs")
    expected_question = question(inputs)
    for index, observed in enumerate(queries):
        source, port = observed["source"].rsplit(":", 1)
        require(observed["peer"] == index and source == "127.0.0.1"
                and port.isdecimal() and 0 < int(port) <= 65535,
                "multi-cap peer index or source differs")
        query_id = observed["query_id"]
        require(type(query_id) is int and 0 <= query_id <= 65535,
                "multi-cap upstream query ID invalid")
        expected = (struct.pack("!6H", query_id, 0x0100, 1, 0, 0, 1)
                    + expected_question + struct.pack("!BHHIH", 0, 41, 1232, 0, 0))
        require(bytes.fromhex(observed["query_hex"]) == expected,
                "multi-cap upstream query wire differs")
    require(row["peer_indices_after_reply"] == list(range(targets))
            and row["winner"] == 0, "multi-cap peer activity or winner differs")
    answer = ipaddress.IPv4Address("192.0.2.11").packed
    expected_response = (struct.pack("!6H", inputs["query_id"], 0x8180, 1, 1, 0, 0)
                         + expected_question + b"\xc0\x0c\x00\x01\x00\x01"
                         + struct.pack("!IH", 60, 4) + answer)
    require(row["client_response"] == {
        "rcode": 0, "address": "192.0.2.11", "ttl": 60,
        "response_hex": expected_response.hex(),
    }, "multi-cap client reply differs")
    return {
        "case_id": inputs["case_id"], "trial": trial["id"],
        "configured_targets": targets, "config_accepted": True,
        "observed_peer_queries_before_reply": targets,
        "observed_peer_queries_after_reply": targets,
        "winner": 0, "client_rcode": 0, "client_address": "192.0.2.11",
        "client_ttl": 60,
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
                    "multi-cap process identity reused")
            processes.add(pid)
            current = {key: row[key] for key in ("runtime", "culture", "assemblies")}
            if provenance is None:
                provenance = current
            require(current == provenance, "multi-cap assembly provenance drift")
            values.append(validate(row, inputs, trial))
        require(values[0] == values[1], "multi-cap independent captures differ")
        trials.append(values[0])
    require(len(processes) == 2 * len(inputs["trials"]), "multi-cap process count differs")

    baseline = load(run, "a", 1)
    for label, mutate in (
        (CONTROLS[0], lambda row: row["route"]["routes"][-1].update(endpoint="127.0.0.99:53")),
        (CONTROLS[1], lambda row: row["peer_queries_before_reply"].pop()),
        (CONTROLS[2], lambda row: row["client_response"].update(address="192.0.2.99")),
        (CONTROLS[3], lambda row: row["assemblies"][0].update(sha256="0" * 64)),
    ):
        changed = copy.deepcopy(baseline)
        mutate(changed)
        try:
            validate(changed, inputs, inputs["trials"][1])
        except ValueError:
            pass
        else:
            raise ValueError(f"multi-cap control accepted: {label}")
    changed = copy.deepcopy(load(run, "b", 1))
    changed["process"] = baseline["process"]
    try:
        require(changed["process"] != baseline["process"], "multi-cap process identity reused")
    except ValueError:
        pass
    else:
        raise ValueError("multi-cap process identity control accepted")
    return {"provenance": provenance, "trials": trials, "controls_rejected": CONTROLS}


def validate_reference(report, inputs):
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"]
              for item in report["provenance"]["assemblies"]}
    require(len(report["provenance"]["assemblies"]) == 4
            and loaded == expected_assemblies()
            and report["provenance"]["runtime"] == "10.0.16"
            and report["provenance"]["culture"] == "en-US",
            "multi-cap submitted provenance differs")
    require(report["controls_rejected"] == CONTROLS,
            "multi-cap submitted controls differ")
    expected = [{
        "case_id": "S05-FORWARD-002", "trial": trial["id"],
        "configured_targets": trial["targets"], "config_accepted": True,
        "observed_peer_queries_before_reply": trial["targets"],
        "observed_peer_queries_after_reply": trial["targets"],
        "winner": 0, "client_rcode": 0, "client_address": "192.0.2.11",
        "client_ttl": 60,
    } for trial in inputs["trials"]]
    require(report["trials"] == expected, "multi-cap submitted trials differ")


if __name__ == "__main__":
    run = Path(sys.argv[1])
    inputs = json.loads(Path(sys.argv[2]).read_text())
    result = compare(run, inputs)
    output = run / "comparison.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(output)
