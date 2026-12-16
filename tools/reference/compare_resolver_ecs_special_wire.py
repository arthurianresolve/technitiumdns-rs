#!/usr/bin/env python3
"""Compare exact-source ECS client packets and controlled peer activity."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import read_capture, require
from compare_resolver_ecs import ROOT, validate_provenance
from compare_resolver_ecs_special import validate_rows as validate_direct_rows
from compare_resolver_ecs_wire import ecs_option, question_wire
from policy_report_wire import record_sections


CONTROLS = (
    "client A changed",
    "client scope changed",
    "peer query ECS changed",
    "peer observer control removed",
    "hidden peer request",
    "peer source changed",
    "loaded assembly digest changed",
    "reused process",
)
NORMALIZATION = {
    "peer_dns_id": "zero the first two bytes of peer query and synthetic peer response after checking equality",
    "peer_udp_source_port": "replace with 127.0.0.1:* after checking the actual loopback source and valid port",
}


def direct_inputs_match(inputs):
    direct = json.loads((ROOT / "evidence/s05/resolver-ecs-special-inputs.json").read_bytes())
    expected = copy.deepcopy(direct)
    expected["scenarios"][1]["query"]["address"] = "198.51.100.0"
    expected["scenarios"][2]["forward_answer"] = "192.0.2.99"
    expected["scenarios"][2]["forward_ttl"] = 90
    require(inputs == expected, "ECS special wire inputs differ from direct control")
    return direct


def validate_wire_provenance(provenance, inputs):
    validate_provenance(provenance, inputs, "DnsServer UDP/CacheZoneManager")
    require(provenance["max_source"] == inputs["max_source"], "ECS special wire maximum differs")
    require(provenance["peer_observer_control"] is True and provenance["quiet_window_ms"] == 50,
            "ECS special peer observer control missing")
    require(provenance["forwarder_peer"] == "127.0.0.11:53011",
            "ECS special controlled forwarder differs")


def validate_wire_rows(rows, inputs, *, normalized):
    direct_inputs_match(inputs)
    direct = json.loads((ROOT / "evidence/s05/resolver-ecs-special-reference.json").read_bytes())
    require(validate_direct_rows(rows, inputs) == direct["comparisons"],
            "ECS special wire cache choice differs from direct reference")
    question = question_wire(inputs["name"])
    for row, scenario, direct_row in zip(rows, inputs["scenarios"], direct["rows"], strict=True):
        require(row["id"] == direct_row["id"] and row["entries"] == direct_row["entries"]
                and row["selected_address"] == direct_row["selected_address"]
                and row["selected_scope"] == direct_row["selected_scope"]
                and row["selected_ttl"] == direct_row["selected_ttl"],
                "ECS special wire cache state differs from direct reference")
        client = ipaddress.ip_address(scenario["query"]["address"])
        source = scenario["query"]["source"]
        option = ecs_option(client, source, 0)
        expected_query = (struct.pack("!6H", row["query_id"], 0x0100, 1, 0, 0, 1)
                          + question + struct.pack("!BHHIH", 0, 41, inputs["udp_limit"], 0, len(option)) + option)
        require(bytes.fromhex(row["query_hex"]) == expected_query,
                "ECS special client query wire differs")
        wire = bytes.fromhex(row["response_hex"])
        require(len(wire) >= 12 + len(question), "ECS special client response truncated")
        require(struct.unpack_from("!6H", wire) == (row["query_id"], 0x8180, 1, 1, 0, 1)
                and wire[12:12 + len(question)] == question,
                "ECS special client response header or question differs")
        answer, authority, additional = record_sections(wire)
        forwarded = "forward_answer" in scenario
        address = scenario["forward_answer"] if forwarded else direct_row["selected_address"]
        ttl = scenario["forward_ttl"] if forwarded else inputs["ttl"]
        scope = 0 if forwarded else direct_row["selected_scope"]
        require(len(answer) == 1 and not authority and len(additional) == 1
                and answer[0].owner == inputs["name"] and answer[0].kind == 1
                and answer[0].dns_class == 1 and answer[0].ttl == ttl
                and answer[0].data == ipaddress.ip_address(address).packed
                and row["wire_address"] == address and row["wire_ttl"] == ttl,
                "ECS special client A answer differs from wire")
        opt = additional[0]
        require(opt.owner == "" and opt.kind == 41 and opt.dns_class == inputs["udp_limit"]
                and opt.ttl == 0 and opt.data == ecs_option(client, source, scope)
                and row["wire_scope"] == scope,
                "ECS special client response scope differs from wire")
        require(row["reply_peer"] == "127.0.0.1:54058" and row["client_source_address"] == "127.0.0.31",
                "ECS special client or server endpoint differs")
        require(type(row["peer_requests"]) is int and row["peer_requests"] == int(forwarded),
                "ECS special peer request count differs")
        if not forwarded:
            require(not any(key in row for key in ("peer_query_hex", "peer_response_hex",
                                               "peer_query_ecs", "peer_requester")),
                    "ECS special cached reply unexpectedly has peer fields")
            continue
        peer_query = bytes.fromhex(row["peer_query_hex"])
        peer_response = bytes.fromhex(row["peer_response_hex"])
        require(len(peer_query) == len(expected_query) and peer_query[2:] == expected_query[2:],
                "ECS special peer query wire differs")
        peer_id = struct.unpack_from("!H", peer_query)[0]
        expected_ecs = f"[IPv{client.version} {source} 0 {ipaddress.ip_network(f'{client}/{source}', strict=False).network_address}]"
        require((peer_id == 0 if normalized else True) and row["peer_query_ecs"] == expected_ecs,
                "ECS special peer query ECS differs")
        expected_response = (struct.pack("!6H", peer_id, 0x8180, 1, 1, 0, 0) + question
                             + b"\xc0\x0c\x00\x01\x00\x01" + struct.pack("!IH", ttl, 4)
                             + ipaddress.ip_address(address).packed)
        require(peer_response == expected_response,
                "ECS special synthetic peer response differs")
        if normalized:
            require(row["peer_requester"] == "127.0.0.1:*", "ECS special normalized peer source differs")
        else:
            address, port = row["peer_requester"].rsplit(":", 1)
            require(address == "127.0.0.1" and port.isdecimal() and 1 <= int(port) <= 65535,
                    "ECS special peer source differs")


def normalize(rows):
    result = copy.deepcopy(rows)
    for row in result:
        if row["peer_requests"] == 1:
            for key in ("peer_query_hex", "peer_response_hex"):
                wire = bytes.fromhex(row[key])
                row[key] = (b"\0\0" + wire[2:]).hex()
            row["peer_requester"] = "127.0.0.1:*"
    return result


def compare(first, second, inputs):
    left, first_rows = first
    right, second_rows = second
    require(type(left["process"]) is int and type(right["process"]) is int
            and left["process"] > 0 and right["process"] > 0 and left["process"] != right["process"],
            "ECS special wire capture did not use independent processes")
    provenance = {key: value for key, value in left.items() if key != "process"}
    other_provenance = {key: value for key, value in right.items() if key != "process"}
    validate_wire_provenance(provenance, inputs)
    validate_wire_provenance(other_provenance, inputs)
    require(provenance == other_provenance, "ECS special wire provenance differs")
    validate_wire_rows(first_rows, inputs, normalized=False)
    validate_wire_rows(second_rows, inputs, normalized=False)
    normalized_first, normalized_second = normalize(first_rows), normalize(second_rows)
    require(normalized_first == normalized_second, "independent ECS special wire observations differ")
    validate_wire_rows(normalized_first, inputs, normalized=True)
    return {"provenance": provenance, "rows": normalized_first, "normalization": NORMALIZATION}


def negative_controls(first, second, inputs):
    bad_answer = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_answer[1][0]["response_hex"])
    old = ipaddress.IPv4Address(bad_answer[1][0]["wire_address"]).packed
    require(wire.count(old) == 1, "ECS special A control could not locate answer bytes")
    bad_answer[1][0]["response_hex"] = wire.replace(old, ipaddress.IPv4Address("192.0.2.98").packed).hex()
    bad_scope = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_scope[1][0]["response_hex"])
    option = ecs_option(ipaddress.ip_address(inputs["scenarios"][0]["query"]["address"]), 24, 24)
    require(wire.count(option) == 1, "ECS special scope control could not locate option bytes")
    replacement = bytearray(option)
    replacement[7] = 32
    bad_scope[1][0]["response_hex"] = wire.replace(option, replacement).hex()
    bad_peer_query = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_peer_query[1][2]["peer_query_hex"])
    option = ecs_option(ipaddress.ip_address(inputs["scenarios"][2]["query"]["address"]), 23, 0)
    require(wire.count(option) == 1, "ECS special peer ECS control could not locate option bytes")
    replacement = bytearray(option)
    replacement[6] = 22
    bad_peer_query[1][2]["peer_query_hex"] = wire.replace(option, replacement).hex()
    no_observer = copy.deepcopy(second)
    no_observer[0]["peer_observer_control"] = False
    hidden_peer = copy.deepcopy(second)
    hidden_peer[1][0]["peer_requests"] = 1
    wrong_source = copy.deepcopy(second)
    wrong_source[1][2]["peer_requester"] = "127.0.0.2:40000"
    bad_digest_a, bad_digest_b = copy.deepcopy(first), copy.deepcopy(second)
    for bad in (bad_digest_a, bad_digest_b):
        bad[0]["assemblies"][0]["sha256"] = "0" * 64
    for label, pair, expected in zip(
        CONTROLS,
        ((first, bad_answer), (first, bad_scope), (first, bad_peer_query), (first, no_observer),
         (first, hidden_peer), (first, wrong_source), (bad_digest_a, bad_digest_b), (first, first)),
        ("client A answer differs", "client response scope differs", "peer query wire differs",
         "peer observer control missing", "peer request count differs", "peer source differs",
         "loaded assembly digest differs", "independent processes"),
        strict=True,
    ):
        try:
            compare(*pair, inputs)
        except ValueError as error:
            require(expected in str(error), f"ECS special wire control failed for the wrong reason: {error}")
        else:
            raise ValueError(f"ECS special wire control accepted: {label}")


def validate_reference(report, inputs):
    validate_wire_provenance(report["provenance"], inputs)
    validate_wire_rows(report["rows"], inputs, normalized=True)
    require(report["normalization"] == NORMALIZATION, "ECS special wire normalization differs")
    require(report["controls_rejected"] == list(CONTROLS), "ECS special wire controls differ")
    require(report["input_sha256"] == hashlib.sha256(
        (ROOT / "evidence/s05/resolver-ecs-special-wire-inputs.json").read_bytes()).hexdigest(),
        "ECS special wire input digest differs")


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
    (args.run / "resolver-ecs-special-wire-comparison.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{len(report['rows'])} ECS special wire cases agreed in processes {first[0]['process']} and {second[0]['process']}")
    print(f"{len(CONTROLS)} controls rejected; peer requests {[row['peer_requests'] for row in report['rows']]}")


if __name__ == "__main__":
    main()
