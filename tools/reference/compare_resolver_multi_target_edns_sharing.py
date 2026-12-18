#!/usr/bin/env python3
"""Compare same-view multi-target work across two client EDNS payload sizes."""

import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import sys

from compare_policy_lists import require
from compare_resolver_multi_target import expected_assemblies
from compare_resolver_sharing import question


CONTROLS = [
    "first client payload changed",
    "second client answer changed",
    "pending worker count changed",
    "extra peer query introduced",
    "private route shadow changed",
    "loaded assembly digest changed",
    "process identity reused",
]


def opt(payload, options=b""):
    return struct.pack("!BHHIH", 0, 41, payload, 0, len(options)) + options


def query(identifier, name, payload):
    return struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 1) + name + opt(payload)


def answer(address, ttl):
    return (b"\xc0\x0c\x00\x01\x00\x01" + struct.pack("!IH", ttl, 4)
            + ipaddress.IPv4Address(address).packed)


def load(run, capture):
    rows = [json.loads(line) for line in (run / f"{capture}-0" / "reference.jsonl").read_text().splitlines()]
    require(len(rows) == 1, "missing multi-target EDNS sharing observation")
    return rows[0]


def independent(left, right):
    require(type(left["process"]) is int and type(right["process"]) is int
            and left["process"] > 0 and right["process"] > 0
            and left["process"] != right["process"],
            "multi-target EDNS sharing process identity reused")


def validate(row, inputs):
    trial = inputs["trials"][0]
    require(row["case_id"] == trial["case_id"] == inputs["case_id"] == "S05-SHARING-001"
            and row["route_case_id"] == inputs["route_case_id"] == "S05-FORWARD-002"
            and row["scenario"] == trial["scenario"] == inputs["scenario"]
            and row["runtime"] == "10.0.16" and row["culture"] == "en-US",
            "multi-target EDNS sharing identity differs")
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"] for item in row["assemblies"]}
    require(len(row["assemblies"]) == 4 and loaded == expected_assemblies(),
            "multi-target EDNS sharing loaded assembly digest differs")
    require(trial["clients"] == ["127.0.0.31:0"] * 2
            and trial["client_payloads"] == [1232, 1400]
            and trial["warm_client_index"] is None
            and row["warm_client_index"] is None and row["warm"] is None,
            "multi-target EDNS sharing caller fixture differs")
    routes = [{"protocol": "Udp", "endpoint": peer, "validation": False}
              for peer in inputs["peers"]]
    route = {"client": "127.0.0.31", "shadow": "127.0.0.31/32",
             "public_ecs": False, "routes": routes}
    require(row["routes"] == [route, route],
            "multi-target EDNS sharing route shadow differs")
    require(row["second_pending_at_first_reply"] is True
            and row["pending_workers_at_first_reply"] == 1
            and row["peer_requests_before_release"] == [1, 1]
            and row["peer_requests_after_release"] is None,
            "multi-target EDNS sharing worker or peer counts differ")
    first_ms, second_ms = row["first"]["elapsed_ms"], row["second"]["elapsed_ms"]
    require(type(first_ms) is int and type(second_ms) is int
            and inputs["client_timeout_ms"] - 100 <= first_ms < inputs["client_timeout_ms"] + 1000
            and 0 <= second_ms < inputs["client_timeout_ms"]
            and inputs["join_delay_ms"] - 200 <= first_ms - second_ms <= inputs["join_delay_ms"] + 500,
            "multi-target EDNS sharing caller timing differs")
    name = question(inputs)
    first_id = inputs["first_id"]
    waiting = b"Waiting for resolver. Please try again."
    waiting_option = struct.pack("!HHH", 15, len(waiting) + 2, 0) + waiting
    client_packets = (
        ("first", first_id, trial["client_payloads"][0],
         struct.pack("!6H", first_id, 0x8182, 1, 0, 0, 1)
         + name + opt(inputs["udp_limit"], waiting_option)),
        ("second", first_id + 1, trial["client_payloads"][1],
         struct.pack("!6H", first_id + 1, 0x8180, 1, 1, 0, 1)
         + name + answer(inputs["address"], inputs["ttl"]) + opt(inputs["udp_limit"])),
    )
    for phase, identifier, payload, response in client_packets:
        require(bytes.fromhex(row[phase]["query_hex"]) == query(identifier, name, payload)
                and bytes.fromhex(row[phase]["response_hex"]) == response,
                f"multi-target EDNS sharing {phase} client wire differs")
    require(len(row["peer_queries"]) == 2
            and all(len(items) == 1 for items in row["peer_queries"]),
            "multi-target EDNS sharing peer count differs")
    for index, items in enumerate(row["peer_queries"]):
        item = items[0]
        source, port = item["source"].rsplit(":", 1)
        identifier = item["query_id"]
        require(item["peer"] == inputs["peers"][index]
                and source == "127.0.0.1" and port.isdecimal() and 0 < int(port) <= 65535
                and type(identifier) is int and 0 <= identifier <= 65535
                and bytes.fromhex(item["query_hex"]) == query(identifier, name, inputs["udp_limit"]),
                "multi-target EDNS sharing peer wire differs")
    peer_id = row["peer_queries"][1][0]["query_id"]
    peer_response = (struct.pack("!6H", peer_id, 0x8180, 1, 1, 0, 1)
                     + name + answer(inputs["address"], inputs["ttl"]) + opt(inputs["udp_limit"]))
    require(row["peer_replies"] == [{"query_id": peer_id, "response_hex": peer_response.hex()}],
            "multi-target EDNS sharing synthetic peer reply differs")
    return {"case_id": inputs["case_id"], "route_case_id": inputs["route_case_id"],
            "scenario": inputs["scenario"], "client_payloads": trial["client_payloads"],
            "response_payloads": [inputs["udp_limit"]] * 2,
            "upstream_payload": inputs["udp_limit"],
            "pending_workers_at_first_reply": 1,
            "peer_requests_before_release": [1, 1],
            "first": {"id": first_id, "rcode": 2, "ede": 0},
            "second": {"id": first_id + 1, "rcode": 0,
                       "address": inputs["address"], "ttl": inputs["ttl"]}}


def compare(run, inputs, input_bytes):
    left, right = load(run, "a"), load(run, "b")
    independent(left, right)
    provenance = {key: left[key] for key in ("runtime", "culture", "assemblies")}
    require(provenance == {key: right[key] for key in provenance},
            "multi-target EDNS sharing provenance drift")
    result = validate(left, inputs)
    require(result == validate(right, inputs),
            "multi-target EDNS sharing independent captures differ")
    for label, reason, mutate in (
        (CONTROLS[0], "first client wire differs", lambda row: row["first"].update(query_hex=
            row["first"]["query_hex"][:-16] + "0578" + row["first"]["query_hex"][-12:])),
        (CONTROLS[1], "second client wire differs", lambda row: row["second"].update(
            response_hex="00" + row["second"]["response_hex"][2:])),
        (CONTROLS[2], "worker or peer counts differ", lambda row: row.update(
            pending_workers_at_first_reply=2)),
        (CONTROLS[3], "peer count differs", lambda row: row["peer_queries"][0].append(
            copy.deepcopy(row["peer_queries"][0][0]))),
        (CONTROLS[4], "route shadow differs", lambda row: row["routes"][1].update(
            shadow="127.0.0.99/32")),
        (CONTROLS[5], "loaded assembly digest differs", lambda row: row["assemblies"][0].update(
            sha256="0" * 64)),
    ):
        changed = copy.deepcopy(left)
        mutate(changed)
        try:
            validate(changed, inputs)
        except ValueError as error:
            require(reason in str(error),
                    f"multi-target EDNS sharing control failed for the wrong reason: {label}: {error}")
        else:
            raise ValueError(f"multi-target EDNS sharing control accepted: {label}")
    changed = copy.deepcopy(right)
    changed["process"] = left["process"]
    try:
        independent(left, changed)
    except ValueError as error:
        require("process identity reused" in str(error),
                f"multi-target EDNS sharing process control failed for the wrong reason: {error}")
    else:
        raise ValueError("multi-target EDNS sharing process identity control accepted")
    return {"provenance": provenance, "input_sha256": hashlib.sha256(input_bytes).hexdigest(),
            "trials": [result], "controls_rejected": CONTROLS}


def validate_reference(report, inputs, input_bytes):
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"]
              for item in report["provenance"]["assemblies"]}
    require(len(report["provenance"]["assemblies"]) == 4
            and loaded == expected_assemblies()
            and report["provenance"]["runtime"] == "10.0.16"
            and report["provenance"]["culture"] == "en-US"
            and report["input_sha256"] == hashlib.sha256(input_bytes).hexdigest()
            and report["controls_rejected"] == CONTROLS,
            "multi-target EDNS sharing submitted provenance differs")
    trial = inputs["trials"][0]
    expected = {"case_id": inputs["case_id"], "route_case_id": inputs["route_case_id"],
                "scenario": inputs["scenario"], "client_payloads": trial["client_payloads"],
                "response_payloads": [inputs["udp_limit"]] * 2,
                "upstream_payload": inputs["udp_limit"],
                "pending_workers_at_first_reply": 1,
                "peer_requests_before_release": [1, 1],
                "first": {"id": inputs["first_id"], "rcode": 2, "ede": 0},
                "second": {"id": inputs["first_id"] + 1, "rcode": 0,
                           "address": inputs["address"], "ttl": inputs["ttl"]}}
    require(report["trials"] == [expected],
            "multi-target EDNS sharing submitted trial differs")


if __name__ == "__main__":
    run = Path(sys.argv[1])
    input_bytes = Path(sys.argv[2]).read_bytes()
    inputs = json.loads(input_bytes)
    output = run / "comparison.json"
    output.write_text(json.dumps(compare(run, inputs, input_bytes), indent=2) + "\n")
    print(output)
