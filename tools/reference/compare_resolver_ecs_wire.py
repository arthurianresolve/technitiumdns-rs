#!/usr/bin/env python3
"""Check original ECS client packets and positive zero-peer observations."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_ecs import validate_provenance, validate_rows
from policy_report_wire import record_sections


CONTROLS = (
    "wire A changed",
    "wire ECS scope changed",
    "peer observer control removed",
    "hidden upstream request",
    "reused process",
)


def question_wire(name):
    labels = [] if name == "." else name.removesuffix(".").split(".")
    require(all(0 < len(label) <= 63 for label in labels)
            and sum(1 + len(label) for label in labels) + 1 <= 255,
            "invalid ECS fixture question name")
    wire = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels)
    return wire + b"\0\0\1\0\1"


def ecs_option(address, source, scope):
    family = 1 if address.version == 4 else 2
    prefix = address.packed[: (source + 7) // 8]
    return struct.pack("!HHHBB", 8, 4 + len(prefix), family, source, scope) + prefix


def validate_wire_rows(rows, inputs):
    direct = json.loads((Path(__file__).resolve().parents[2] / "evidence/s05/resolver-ecs-reference.json").read_text())
    require(len(rows) == len(direct["rows"]), "ECS wire case membership differs")
    question = question_wire(inputs["name"])
    for row, scenario, direct_row in zip(rows, inputs["scenarios"], direct["rows"], strict=True):
        require(row["id"] == direct_row["id"], "ECS direct and wire case identity differs")
        client = ipaddress.ip_address(scenario["query"]["address"])
        source = scenario["query"]["source"]
        option = ecs_option(client, source, 0)
        expected_query = (
            struct.pack("!6H", row["query_id"], 0x0100, 1, 0, 0, 1)
            + question + struct.pack("!BHHIH", 0, 41, inputs["udp_limit"], 0, len(option)) + option
        )
        require(bytes.fromhex(row["query_hex"]) == expected_query, "ECS client query wire differs")
        wire = bytes.fromhex(row["response_hex"])
        require(len(wire) >= 12 + len(question), "ECS client reply truncated")
        ident, flags, qd, an, ns, ar = struct.unpack_from("!6H", wire)
        require(
            (ident, flags, qd, an, ns, ar) == (row["query_id"], 0x8180, 1, 1, 0, 1)
            and wire[12:12 + len(question)] == question,
            "ECS client reply header or question differs",
        )
        answer, authority, additional = record_sections(wire)
        require(
            len(answer) == 1 and not authority and len(additional) == 1
            and answer[0].owner == inputs["name"] and answer[0].kind == 1
            and answer[0].dns_class == 1 and answer[0].ttl == inputs["ttl"]
            and answer[0].data == ipaddress.ip_address(row["wire_address"]).packed,
            "ECS client A answer differs from wire",
        )
        opt = additional[0]
        require(opt.owner == "" and opt.kind == 41 and opt.dns_class == inputs["udp_limit"] and opt.ttl == 0,
                "ECS response OPT header differs")
        require(opt.data == ecs_option(client, source, row["wire_scope"]), "ECS response scope differs from wire")
        require(
            row["wire_address"] == row["selected_address"] == direct_row["selected_address"]
            and row["wire_scope"] == row["selected_scope"] == direct_row["selected_scope"]
            and row["wire_ttl"] == row["selected_ttl"] == direct_row["selected_ttl"] == inputs["ttl"],
            "ECS wire outcome differs from the direct cache result",
        )
        require(row["reply_peer"] == "127.0.0.1:54058" and row["client_source_address"] == "127.0.0.31",
                "ECS client or server endpoint differs")
        require(type(row["peer_requests"]) is int and row["peer_requests"] == 0,
                "ECS peer request count differs")


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left["process"]) is int and type(right["process"]) is int
            and left["process"] > 0 and right["process"] > 0 and left["process"] != right["process"],
            "ECS wire capture did not use independent processes")
    provenance = {key: value for key, value in left.items() if key != "process"}
    other_provenance = {key: value for key, value in right.items() if key != "process"}
    validate_provenance(provenance, inputs, "DnsServer UDP/CacheZoneManager")
    validate_provenance(other_provenance, inputs, "DnsServer UDP/CacheZoneManager")
    require(provenance == other_provenance,
            "ECS wire provenance differs")
    require(provenance["peer_observer_control"] is True and provenance["quiet_window_ms"] == 50,
            "ECS peer observer control missing")
    require(provenance["forwarder_peer"] == "127.0.0.11:53011", "ECS controlled forwarder differs")
    require(validate_rows(first_rows, inputs) == validate_rows(second_rows, inputs), "ECS direct observations differ")
    validate_wire_rows(first_rows, inputs)
    validate_wire_rows(second_rows, inputs)
    require(first_rows == second_rows, "independent ECS wire observations differ")
    return {"provenance": provenance, "rows": first_rows}


def validate_reference(report, inputs):
    provenance = report["provenance"]
    validate_provenance(provenance, inputs, "DnsServer UDP/CacheZoneManager")
    require(provenance["peer_observer_control"] is True and provenance["quiet_window_ms"] == 50,
            "stored ECS peer observer control missing")
    require(provenance["forwarder_peer"] == "127.0.0.11:53011", "stored ECS forwarder differs")
    validate_rows(report["rows"], inputs)
    validate_wire_rows(report["rows"], inputs)
    require(report["input_sha256"] == hashlib.sha256(
        (Path(__file__).resolve().parents[2] / "evidence/s05/resolver-ecs-inputs.json").read_bytes()).hexdigest(),
        "stored ECS wire input digest differs")
    require(report["controls_rejected"] == list(CONTROLS), "stored ECS wire controls differ")


def negative_controls(first, second, inputs):
    bad_answer = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_answer[1][0]["response_hex"])
    old = ipaddress.IPv4Address(bad_answer[1][0]["wire_address"]).packed
    require(wire.count(old) == 1, "ECS control could not locate answer bytes")
    bad_answer[1][0]["response_hex"] = wire.replace(old, ipaddress.IPv4Address("192.0.2.99").packed).hex()
    bad_scope = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_scope[1][0]["response_hex"])
    option = ecs_option(ipaddress.ip_address(inputs["scenarios"][0]["query"]["address"]), 24, 16)
    require(wire.count(option) == 1, "ECS control could not locate scope bytes")
    replacement = bytearray(option)
    replacement[7] = 24
    bad_scope[1][0]["response_hex"] = wire.replace(option, replacement).hex()
    no_observer = copy.deepcopy(second)
    no_observer[0]["peer_observer_control"] = False
    hidden_peer = copy.deepcopy(second)
    hidden_peer[1][0]["peer_requests"] = 1
    for label, fault, message in zip(
        CONTROLS,
        (bad_answer, bad_scope, no_observer, hidden_peer, first),
        ("client A answer differs", "response scope differs", "provenance differs",
         "peer request count differs", "independent processes"),
        strict=True,
    ):
        try:
            compare(first, fault, inputs)
        except ValueError as error:
            require(message in str(error), f"ECS wire control failed for the wrong reason: {error}")
        else:
            raise ValueError(f"ECS wire control accepted: {label}")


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
    (args.run / "resolver-ecs-wire-comparison.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{len(report['rows'])} ECS wire cases agreed in processes {first[0]['process']} and {second[0]['process']}")
    print(f"{len(CONTROLS)} wire controls rejected; all cached replies had zero observed peer requests")


if __name__ == "__main__":
    main()
