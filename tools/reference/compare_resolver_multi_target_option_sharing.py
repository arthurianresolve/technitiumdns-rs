#!/usr/bin/env python3
"""Validate repeated pinned-original observations for distinct EDNS options."""

import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import sys

from compare_policy_lists import require
from compare_resolver_multi_target import expected_assemblies
from policy_report_wire import report_text, sections


CONTROLS = (
    "peer request count changed",
    "option-bearing upstream query changed",
    "surviving client answer changed",
    "pending worker count changed",
    "loaded assembly digest changed",
    "process identity reused",
)
REFERENCE_SOURCE_COMMITS = {
    "DnsServer": "9c16176002f17d88a255180d2668169411dc39e7",
    "TechnitiumLibrary": "e977ca5c56e0eda080b17fcd6eb4291c108be7db",
}


def question_wire(name):
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0\0\1\0\1"


def query_wire(identifier, name, payload, options):
    option_data = b"".join(struct.pack("!HH", code, len(bytes.fromhex(value))) + bytes.fromhex(value)
                           for code, value in options)
    opt = b"\0" + struct.pack("!HHIH", 41, payload, 0, len(option_data)) + option_data
    return struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 1) + question_wire(name) + opt


def parse_query(packet, name):
    require(len(packet) >= 17, "option-sharing query is truncated")
    identifier, flags, questions, answers, authority, additional = struct.unpack_from("!6H", packet)
    require(flags == 0x0100 and questions == 1 and answers == authority == 0 and additional == 1,
            "option-sharing query header differs")
    expected = question_wire(name)
    require(packet[12:12 + len(expected)] == expected, "option-sharing query question differs")
    offset = 12 + len(expected)
    require(packet[offset] == 0, "option-sharing OPT owner differs")
    code, payload, ttl, length = struct.unpack_from("!HHIH", packet, offset + 1)
    require(code == 41 and ttl == 0 and offset + 11 + length == len(packet),
            "option-sharing OPT record differs")
    data = packet[offset + 11:]
    options = []
    cursor = 0
    while cursor < len(data):
        require(cursor + 4 <= len(data), "option-sharing EDNS option is truncated")
        option, option_length = struct.unpack_from("!HH", data, cursor)
        cursor += 4
        require(cursor + option_length <= len(data), "option-sharing EDNS option data is truncated")
        options.append((option, data[cursor:cursor + option_length].hex()))
        cursor += option_length
    return {"id": identifier, "payload": payload, "options": options}


def response_result(exchange, inputs, identifier, expected_rcode, expected_options):
    sent = bytes.fromhex(exchange["query_hex"])
    request = parse_query(sent, inputs["name"])
    require(request["id"] == identifier and request["payload"] == inputs["udp_limit"],
            "option-sharing client request differs")
    require(request["options"] == expected_options, "option-sharing client EDNS option differs")
    received = bytes.fromhex(exchange["response_hex"])
    require(len(received) >= 12 and struct.unpack_from("!H", received)[0] == identifier,
            "option-sharing client reply is uncorrelated")
    flags = struct.unpack_from("!H", received, 2)[0]
    require(flags == 0x8180 | expected_rcode,
            "option-sharing client reply code differs")
    expected_question = question_wire(inputs["name"])
    require(received[12:12 + len(expected_question)] == expected_question,
            "option-sharing client reply question differs")
    answers, authority, additional = sections(received, answer_owner=inputs["name"].lower())
    _, ede = report_text((), additional)
    require(not authority, "option-sharing response has unexpected authority records")
    require(len(additional) == 1 and additional[0][0] == 41,
            "option-sharing response OPT record differs")
    option_codes = []
    options_wire = additional[0][2]
    offset = 0
    while offset < len(options_wire):
        require(offset + 4 <= len(options_wire), "option-sharing response EDNS option is truncated")
        code, length = struct.unpack_from("!HH", options_wire, offset)
        require(offset + 4 + length <= len(options_wire), "option-sharing response EDNS value is truncated")
        option_codes.append(code)
        offset += 4 + length
    require(option_codes == ([15] if expected_rcode == 2 else []),
            "option-sharing response EDNS option set differs")
    if expected_rcode == 2:
        require(not answers and ede == [{"code": 0, "text": "Waiting for resolver. Please try again."}],
                "option-sharing timeout diagnostic differs")
        return {"id": identifier, "rcode": 2, "answer": None, "ttl": None,
                "ede": ede, "response_option_codes": option_codes}
    expected_answer = [(1, inputs["ttl"], ipaddress.IPv4Address(inputs["address"]).packed)]
    require(answers == expected_answer and not ede, "option-sharing survivor answer differs")
    return {"id": identifier, "rcode": 0, "answer": inputs["address"], "ttl": inputs["ttl"],
            "ede": [], "response_option_codes": option_codes}


def load(run, capture):
    rows = [json.loads(line) for line in (run / f"{capture}-0" / "reference.jsonl").read_text().splitlines()]
    require(len(rows) == 1, "missing option-sharing original observation")
    return rows[0]


def observer_source_hashes():
    root = Path(__file__).resolve().parents[2]
    paths = (
        "tools/reference/capture_resolver_views.sh",
        "tools/reference/ResolverViews/Program.cs",
        "tools/reference/ResolverViews/ResolverMultiTargetSharing.cs",
        "tools/reference/compare_resolver_multi_target_option_sharing.py",
    )
    return {path: hashlib.sha256((root / path).read_bytes()).hexdigest() for path in paths}


def independent(left, right):
    require(type(left.get("process")) is int and type(right.get("process")) is int
            and left["process"] > 0 and right["process"] > 0 and left["process"] != right["process"],
            "option-sharing process identity reused")


def validate(row, inputs):
    trial = inputs["trials"][0]
    require(row["case_id"] == trial["case_id"] == inputs["case_id"] == "S05-SHARING-001"
            and row["route_case_id"] == inputs["route_case_id"] == "S05-FORWARD-002"
            and row["scenario"] == trial["scenario"] == inputs["scenario"]
            and row["runtime"] == "10.0.16" and row["culture"] == "en-US",
            "option-sharing observation identity differs")
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"] for item in row["assemblies"]}
    require(len(row["assemblies"]) == 4 and loaded == expected_assemblies(),
            "option-sharing loaded assembly digest differs")
    require(trial["clients"] == ["127.0.0.31:0"] * 2
            and trial["client_payloads"] == [inputs["udp_limit"]] * 2
            and row["warm_client_index"] is None and row["warm"] is None,
            "option-sharing caller fixture differs")
    options = [[(option["code"], option["data_hex"]) for option in caller]
               for caller in trial["client_unknown_options"]]
    require(options == [[(65001, "01")], [(65002, "02")]],
            "option-sharing EDNS option fixture differs")
    routes = [{"protocol": "Udp", "endpoint": peer, "validation": False} for peer in inputs["peers"]]
    route = {"client": "127.0.0.31", "shadow": "127.0.0.31/32", "public_ecs": False, "routes": routes}
    require(row["routes"] == [route, route], "option-sharing route shadow differs")
    require(row["second_pending_at_first_reply"] is True,
            "option-sharing second caller did not remain pending")
    workers = row["pending_workers_at_first_reply"]
    require(type(workers) is int and workers in (1, 2), "option-sharing worker count is invalid")
    require(len(row["peer_queries"]) == 2 and all(len(items) == workers for items in row["peer_queries"])
            and row["peer_requests_before_release"] == [workers, workers]
            and row["peer_requests_after_release"] is None,
            "option-sharing peer request count differs")
    allowed_options = {tuple(tuple(option) for option in value) for value in options}
    upstream_options = []
    for index, peer_rows in enumerate(row["peer_queries"]):
        for observed in peer_rows:
            query = parse_query(bytes.fromhex(observed["query_hex"]), inputs["name"])
            source, port = observed["source"].rsplit(":", 1)
            require(observed["peer"] == inputs["peers"][index] and source == "127.0.0.1"
                    and port.isdecimal() and 0 < int(port) <= 65535
                    and query["payload"] == inputs["udp_limit"],
                    "option-sharing upstream query attribution differs")
            require(tuple(tuple(option) for option in query["options"]) in allowed_options | {()},
                    "option-sharing upstream EDNS option changed")
            upstream_options.append(query["options"])
    first_ms, second_ms = row["first"]["elapsed_ms"], row["second"]["elapsed_ms"]
    require(type(first_ms) is int and type(second_ms) is int
            and inputs["client_timeout_ms"] - 100 <= first_ms < inputs["client_timeout_ms"] + 1000
            and 0 <= second_ms < inputs["client_timeout_ms"]
            and inputs["join_delay_ms"] - 200 <= first_ms - second_ms <= inputs["join_delay_ms"] + 500,
            "option-sharing caller timing differs")
    first = response_result(row["first"], inputs, inputs["first_id"], 2, options[0])
    second = response_result(row["second"], inputs, inputs["first_id"] + 1, 0, options[1])
    require(row["peer_replies"] and len(row["peer_replies"]) == workers,
            "option-sharing peer reply count differs")
    for query_row, reply in zip(row["peer_queries"][1], row["peer_replies"], strict=True):
        upstream = parse_query(bytes.fromhex(query_row["query_hex"]), inputs["name"])
        question = question_wire(inputs["name"])
        answer = (b"\xc0\x0c\x00\x01\x00\x01" + struct.pack("!IH", inputs["ttl"], 4)
                  + ipaddress.IPv4Address(inputs["address"]).packed)
        expected = (struct.pack("!6H", upstream["id"], 0x8180, 1, 1, 0, 1)
                    + question + answer
                    + b"\0" + struct.pack("!HHIH", 41, inputs["udp_limit"], 0, 0))
        require(reply["query_id"] == upstream["id"]
                and bytes.fromhex(reply["response_hex"]) == expected,
                "option-sharing synthetic peer reply differs")
    return {
        "case_id": inputs["case_id"], "route_case_id": inputs["route_case_id"],
        "scenario": inputs["scenario"], "client_options": options,
        "pending_workers_at_first_reply": workers,
        "peer_requests_before_release": [workers, workers],
        "upstream_options_by_peer": [
            [parse_query(bytes.fromhex(item["query_hex"]), inputs["name"])["options"] for item in peer]
            for peer in row["peer_queries"]
        ],
        "first": first, "second": second,
    }


def compare(run, inputs, input_bytes):
    left, right = load(run, "a"), load(run, "b")
    independent(left, right)
    provenance = {key: left[key] for key in ("runtime", "culture", "assemblies")}
    require(provenance == {key: right[key] for key in provenance},
            "option-sharing original provenance drift")
    first, second = validate(left, inputs), validate(right, inputs)
    require(first == second, "independent option-sharing original observations differ")
    for label, reason, mutate in (
        (CONTROLS[0], "peer request count differs", lambda row: row["peer_queries"][0].pop()),
        (CONTROLS[1], "upstream EDNS option changed", lambda row: row["peer_queries"][0][0].update(
            query_hex=query_wire(parse_query(bytes.fromhex(row["peer_queries"][0][0]["query_hex"]),
                                             inputs["name"])["id"], inputs["name"], inputs["udp_limit"],
                                 [(65003, "03")]).hex())),
        (CONTROLS[2], "client reply is uncorrelated", lambda row: row["second"].update(
            response_hex=row["first"]["response_hex"])),
        (CONTROLS[3], "worker count is invalid", lambda row: row.update(pending_workers_at_first_reply=3)),
        (CONTROLS[4], "assembly digest differs", lambda row: row["assemblies"][0].update(sha256="0" * 64)),
    ):
        changed = copy.deepcopy(left)
        mutate(changed)
        try:
            validate(changed, inputs)
        except ValueError as error:
            require(reason in str(error), f"option-sharing control failed for wrong reason: {label}: {error}")
        else:
            raise ValueError(f"option-sharing control accepted: {label}")
    changed = copy.deepcopy(right)
    changed["process"] = left["process"]
    try:
        independent(left, changed)
    except ValueError as error:
        require("process identity reused" in str(error), "option-sharing process control failed incorrectly")
    else:
        raise ValueError("option-sharing process identity control accepted")
    return {"provenance": provenance, "reference_source_commits": REFERENCE_SOURCE_COMMITS,
            "input_sha256": hashlib.sha256(input_bytes).hexdigest(),
            "observer_source_sha256": observer_source_hashes(),
            "trial": first, "controls_rejected": list(CONTROLS)}


def validate_reference(report, inputs, input_bytes):
    require(report["input_sha256"] == hashlib.sha256(input_bytes).hexdigest()
            and report["reference_source_commits"] == REFERENCE_SOURCE_COMMITS
            and report["observer_source_sha256"] == observer_source_hashes()
            and report["controls_rejected"] == list(CONTROLS),
            "option-sharing submitted provenance differs")
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"]
              for item in report["provenance"]["assemblies"]}
    require(len(loaded) == 4 and loaded == expected_assemblies()
            and report["provenance"]["runtime"] == "10.0.16"
            and report["provenance"]["culture"] == "en-US"
            and report["trial"]["case_id"] == inputs["case_id"]
            and report["trial"]["scenario"] == inputs["scenario"]
            and report["trial"]["client_options"] == [[[65001, "01"]], [[65002, "02"]]]
            and report["trial"]["upstream_options_by_peer"] == [[[]], [[]]]
            and report["trial"]["first"] == {
                "id": inputs["first_id"], "rcode": 2, "answer": None, "ttl": None,
                "ede": [{"code": 0, "text": "Waiting for resolver. Please try again."}],
                "response_option_codes": [15],
            }
            and report["trial"]["second"] == {
                "id": inputs["first_id"] + 1, "rcode": 0,
                "answer": inputs["address"], "ttl": inputs["ttl"], "ede": [],
                "response_option_codes": [],
            },
            "option-sharing submitted original identity differs")
    require(report["trial"]["pending_workers_at_first_reply"] in (1, 2)
            and report["trial"]["peer_requests_before_release"] == [
                report["trial"]["pending_workers_at_first_reply"]] * 2
            and report["trial"]["first"]["rcode"] == 2
            and report["trial"]["second"]["rcode"] == 0,
            "option-sharing submitted original observation differs")


if __name__ == "__main__":
    run = Path(sys.argv[1])
    input_bytes = Path(sys.argv[2]).read_bytes()
    inputs = json.loads(input_bytes)
    output = run / "comparison.json"
    output.write_text(json.dumps(compare(run, inputs, input_bytes), indent=2) + "\n")
    print(output)
