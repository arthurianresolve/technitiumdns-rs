#!/usr/bin/env python3
"""Compare original public ECS plus private Advanced Forwarding views."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare import ROOT
from compare_policy_lists import require
from compare_resolver_ecs_wire import ecs_option, question_wire
from compare_resolver_views import expected_assemblies
from policy_report_wire import record_sections


CONTROLS = (
    "client query wire changed",
    "warm public ECS scope changed",
    "cold peer label changed",
    "app public ECS observation hidden",
    "second view cache entry removed",
    "loaded assembly digest changed",
    "reused process",
)


def load(run, capture, index):
    rows = [json.loads(line) for line in (run / f"{capture}-{index}" / "reference.jsonl").read_text().splitlines()]
    require(len(rows) == 2, "missing joint ECS observation row")
    return rows


def client_query_wire(inputs, view):
    client = ipaddress.ip_address(inputs["ecs_address"])
    source = inputs["ecs_source"]
    option = ecs_option(client, source, 0)
    question = question_wire(inputs["name"])
    query_id = inputs["first_id"] + view
    return (struct.pack("!6H", query_id, 0x0100, 1, 0, 0, 1)
            + question + struct.pack("!BHHIH", 0, 41, inputs["udp_limit"], 0, len(option)) + option)


def validate_packet(row, inputs, view, phase):
    client = ipaddress.ip_address(inputs["ecs_address"])
    source = inputs["ecs_source"]
    question = question_wire(inputs["name"])
    query_id = inputs["first_id"] + view
    expected_query = client_query_wire(inputs, view)
    require(row["query_id"] == query_id and bytes.fromhex(row["query_hex"]) == expected_query
            and row["query_public_ecs"] == f"[IPv{client.version} {source} 0 {client}]",
            "joint ECS client query wire differs")
    response = bytes.fromhex(row["response_hex"])
    scope = 0 if phase == "cold" else 32
    require(len(response) >= 12 + len(question)
            and struct.unpack_from("!6H", response) == (query_id, 0x8180, 1, 1, 0, 1)
            and response[12:12 + len(question)] == question,
            "joint ECS client response header or question differs")
    answer, authority, additional = record_sections(response)
    address = inputs["answers"][view]
    require(len(answer) == 1 and not authority and len(additional) == 1
            and answer[0].owner == inputs["name"] and answer[0].kind == 1
            and answer[0].dns_class == 1 and answer[0].ttl == inputs["ttl"]
            and answer[0].data == ipaddress.ip_address(address).packed
            and row["response_address"] == address and row["response_ttl"] == inputs["ttl"],
            "joint ECS client A answer differs from wire")
    opt = additional[0]
    network = ipaddress.ip_network(f"{client}/{source}", strict=False).network_address
    require(opt.owner == "" and opt.kind == 41 and opt.dns_class == inputs["udp_limit"]
            and opt.ttl == 0 and opt.data == ecs_option(client, source, scope)
            and row["response_public_ecs"] == f"[IPv{client.version} {source} {scope} {network}]",
            "joint ECS client response ECS wire differs")
    require(row["client"] == inputs["clients"][view]
            and row["client_source_address"] == inputs["clients"][view]
            and row["reply_peer"] == inputs["server"],
            "joint ECS client or server endpoint differs")
    if phase == "warm":
        require(row["peer_requests"] == 0 and all(row[key] is None for key in (
            "peer_index", "peer_query_hex", "peer_query_public_ecs", "peer_requester", "peer_response_hex")),
            "joint ECS warm peer count differs")
        return {"view": view, "query_hex": row["query_hex"],
                "address": address, "ttl": inputs["ttl"], "ecs_scope": scope,
                "peer_requests": 0, "peer": None}
    require(row["peer_requests"] == 1 and row["peer_index"] == view
            and row["peer_query_public_ecs"] is None,
            "joint ECS cold peer attribution differs")
    upstream = bytes.fromhex(row["peer_query_hex"])
    require(len(upstream) >= 12, "joint ECS peer query truncated")
    upstream_id = struct.unpack_from("!H", upstream)[0]
    expected_upstream = (struct.pack("!6H", upstream_id, 0x0100, 1, 0, 0, 1)
                         + question + struct.pack("!BHHIH", 0, 41, inputs["udp_limit"], 0, 0))
    require(upstream == expected_upstream, "joint ECS peer query wire differs")
    expected_peer_response = (
        struct.pack("!6H", upstream_id, 0x8180, 1, 1, 0, 0) + question
        + b"\xc0\x0c\x00\x01\x00\x01" + struct.pack("!IH", inputs["ttl"], 4)
        + ipaddress.ip_address(address).packed
    )
    require(bytes.fromhex(row["peer_response_hex"]) == expected_peer_response,
            "joint ECS synthetic peer response differs")
    peer_source, port = row["peer_requester"].rsplit(":", 1)
    require(peer_source == "127.0.0.1" and port.isdecimal() and 1 <= int(port) <= 65535,
            "joint ECS peer source differs")
    return {"view": view, "query_hex": row["query_hex"],
            "address": address, "ttl": inputs["ttl"], "ecs_scope": scope,
            "peer_requests": 1, "peer": inputs["peers"][view], "upstream_public_ecs": False}


def validate(header, observed, inputs, trial):
    require(header["case_id"] == inputs["case"] == "S05-ECS-001"
            and header["trial"] == trial["id"] and header["order"] == trial["order"]
            and header["peer_observer_control"] is True and header["quiet_ms"] == inputs["quiet_ms"] == 50
            and header["culture"] == "en-US" and header["runtime"] == "10.0.16",
            "joint ECS provenance or observer control differs")
    loaded = {row["identity"].split(", ", 1)[0]: row["sha256"] for row in header["assemblies"]}
    require(len(header["assemblies"]) == 4 and loaded == expected_assemblies(),
            "joint ECS loaded assembly digest differs")
    order = trial["order"]
    routes = observed["routes"]
    require(len(routes) == 4, "joint ECS route trace count differs")
    for index, view in enumerate([*order, *order]):
        require(routes[index] == {
            "client": inputs["clients"][view], "shadow": f"{inputs['clients'][view]}/32",
            "public_ecs": True,
            "routes": [{"protocol": "Udp", "endpoint": inputs["peers"][view], "validation": False}],
        }, "joint ECS app route or public ECS observation differs")
    rows = observed["rows"]
    require(len(rows) == 4, "joint ECS query count differs")
    cold, warm = [], []
    for index, (phase, view) in enumerate([(phase, view) for phase in ("cold", "warm") for view in order]):
        row = rows[index]
        require(row["phase"] == phase and row["view"] == view,
                "joint ECS phase or view order differs")
        (cold if phase == "cold" else warm).append(validate_packet(row, inputs, view, phase))
    expected_entries = sorted(({
        "marker": client, "address": inputs["answers"][view], "expired": False,
    } for view, client in enumerate(inputs["clients"])), key=lambda entry: entry["marker"])
    require(observed["entries"] == expected_entries and observed["cache_by_view"] == inputs["answers"],
            "joint ECS view cache state differs")
    return {"case_id": inputs["case"], "trial": trial["id"], "order": order,
            "routes": routes, "cold": cold, "warm": warm,
            "entries": observed["entries"], "cache_by_view": observed["cache_by_view"]}


def compare(first, second, inputs):
    require(len(first) == len(second) == len(inputs["trials"]) == 2,
            "joint ECS trial membership differs")
    used = set()
    result = []
    provenance = None
    for index, trial in enumerate(inputs["trials"]):
        pair = []
        for capture in (first, second):
            header, observed = capture[index]
            process = header["process"]
            require(type(process) is int and process > 0 and process not in used,
                    "joint ECS capture did not use independent processes")
            used.add(process)
            summary = validate(header, observed, inputs, trial)
            current = {key: header[key] for key in ("runtime", "culture", "assemblies")}
            if provenance is None:
                provenance = current
            require(current == provenance, "joint ECS process provenance differs")
            pair.append(summary)
        require(pair[0] == pair[1], "joint ECS observations differ between independent processes")
        result.append(pair[0])
    return {"provenance": provenance, "trials": result}


def negative_controls(first, second, inputs):
    wrong_query = copy.deepcopy(second)
    wire = bytearray.fromhex(wrong_query[0][1]["rows"][0]["query_hex"])
    wire[0] ^= 1
    wrong_query[0][1]["rows"][0]["query_hex"] = wire.hex()
    wrong_scope = copy.deepcopy(second)
    wire = bytearray.fromhex(wrong_scope[0][1]["rows"][2]["response_hex"])
    option = ecs_option(ipaddress.ip_address(inputs["ecs_address"]), inputs["ecs_source"], 32)
    require(wire.count(option) == 1, "joint ECS control could not locate warm scope")
    replacement = bytearray(option)
    replacement[7] = 0
    wrong_scope[0][1]["rows"][2]["response_hex"] = wire.replace(option, replacement).hex()
    wrong_peer = copy.deepcopy(second)
    wrong_peer[0][1]["rows"][0]["peer_index"] = 1 - wrong_peer[0][1]["rows"][0]["peer_index"]
    hidden_public = copy.deepcopy(second)
    hidden_public[0][1]["routes"][0]["public_ecs"] = False
    missing_cache = copy.deepcopy(second)
    missing_cache[0][1]["cache_by_view"][1] = None
    bad_digest_a, bad_digest_b = copy.deepcopy(first), copy.deepcopy(second)
    for capture in (bad_digest_a, bad_digest_b):
        capture[0][0]["assemblies"][0]["sha256"] = "0" * 64
    reused = copy.deepcopy(second)
    reused[0][0]["process"] = first[0][0]["process"]
    for label, pair, expected in zip(
        CONTROLS,
        ((first, wrong_query), (first, wrong_scope), (first, wrong_peer), (first, hidden_public),
         (first, missing_cache), (bad_digest_a, bad_digest_b), (first, reused)),
        ("client query wire differs", "client response ECS wire differs", "cold peer attribution differs",
         "app route or public ECS", "view cache state differs", "loaded assembly digest",
         "independent processes"),
        strict=True,
    ):
        try:
            compare(*pair, inputs)
        except ValueError as error:
            require(expected in str(error), f"joint ECS control failed for the wrong reason: {error}")
        else:
            raise ValueError(f"joint ECS control accepted: {label}")


def validate_reference(report, inputs):
    provenance = report["provenance"]
    loaded = {row["identity"].split(", ", 1)[0]: row["sha256"] for row in provenance["assemblies"]}
    require(len(provenance["assemblies"]) == 4 and loaded == expected_assemblies()
            and provenance["culture"] == "en-US" and provenance["runtime"] == "10.0.16",
            "stored joint ECS provenance differs")
    require(report["controls_rejected"] == list(CONTROLS)
            and len(report["trials"]) == len(inputs["trials"]),
            "stored joint ECS case membership differs")
    for row, trial in zip(report["trials"], inputs["trials"], strict=True):
        require(row["case_id"] == inputs["case"] and row["trial"] == trial["id"]
                and row["order"] == trial["order"] and row["cache_by_view"] == inputs["answers"],
                "stored joint ECS identity or cache differs")
        expected_entries = sorted(({
            "marker": client, "address": inputs["answers"][view], "expired": False,
        } for view, client in enumerate(inputs["clients"])), key=lambda entry: entry["marker"])
        require(row["entries"] == expected_entries and len(row["routes"]) == 4,
                "stored joint ECS view entries differ")
        for index, view in enumerate([*trial["order"], *trial["order"]]):
            require(row["routes"][index] == {
                "client": inputs["clients"][view], "shadow": f"{inputs['clients'][view]}/32",
                "public_ecs": True,
                "routes": [{"protocol": "Udp", "endpoint": inputs["peers"][view], "validation": False}],
            }, "stored joint ECS route differs")
        for phase, scope, count in (("cold", 0, 1), ("warm", 32, 0)):
            require(len(row[phase]) == 2, "stored joint ECS reply count differs")
            for result, view in zip(row[phase], trial["order"], strict=True):
                require(result["view"] == view and result["address"] == inputs["answers"][view]
                        and result["query_hex"] == client_query_wire(inputs, view).hex()
                        and result["ttl"] == inputs["ttl"] and result["ecs_scope"] == scope
                        and result["peer_requests"] == count
                        and result["peer"] == (inputs["peers"][view] if count else None),
                        "stored joint ECS answer, scope or peer count differs")
                if count:
                    require(result["upstream_public_ecs"] is False,
                            "stored joint ECS upstream exposed public ECS")
    require(report["input_sha256"] == hashlib.sha256(
        (ROOT / "evidence/s05/resolver-ecs-joint-inputs.json").read_bytes()).hexdigest(),
        "stored joint ECS input digest differs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("inputs", type=Path)
    args = parser.parse_args()
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    captures = [[load(args.run, capture, index) for index in range(len(inputs["trials"]))]
                for capture in ("a", "b")]
    report = compare(*captures, inputs)
    negative_controls(*captures, inputs)
    report["input_sha256"] = hashlib.sha256(input_bytes).hexdigest()
    report["controls_rejected"] = list(CONTROLS)
    (args.run / "resolver-ecs-joint-comparison.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{len(report['trials'])} joint ECS/view trials agreed across {2 * len(inputs['trials'])} processes")
    print(f"{len(CONTROLS)} controls rejected; cold scopes 0, warm scopes 32, warm peer count zero")


if __name__ == "__main__":
    main()
