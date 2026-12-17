#!/usr/bin/env python3
"""Compare a chronological pinned-server ECS cache fill through one peer."""

import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import sys

from compare_policy_lists import require
from compare_resolver_ecs import validate_provenance
from compare_resolver_ecs_wire import ecs_option, question_wire


CONTROLS = [
    "source-zero warm answer changed",
    "source-zero warm ECS introduced",
    "ordinary warm peer request introduced",
    "second cache entry removed",
    "source-zero upstream ECS introduced",
    "peer observer control removed",
    "loaded assembly digest changed",
    "process identity reused",
]


def opt(payload, options=b""):
    return struct.pack("!BHHIH", 0, 41, payload, 0, len(options)) + options


def answer(address, ttl):
    return (b"\xc0\x0c\x00\x01\x00\x01" + struct.pack("!IH", ttl, 4)
            + ipaddress.IPv4Address(address).packed)


def load(run, capture):
    rows = [json.loads(line) for line in (run / f"reference-{capture}.jsonl").read_text().splitlines()]
    require(len(rows) == 1, "missing chronological ECS observation")
    return rows[0]


def independent(left, right):
    require(type(left["process"]) is int and type(right["process"]) is int
            and left["process"] > 0 and right["process"] > 0
            and left["process"] != right["process"],
            "chronological ECS process identity reused")


def validate(row, inputs):
    validate_provenance(row, inputs, "DnsServer UDP/chronological peer fill")
    require(row["peer_observer_control"] is True
            and row["quiet_window_ms"] == inputs["quiet_ms"] == 50
            and row["forwarder_peer"] == inputs["peer"] == "127.0.0.11:53011"
            and len(row["rows"]) == len(inputs["steps"]) == 4,
            "chronological ECS observer or membership differs")
    require([step["id"] for step in inputs["steps"]]
            == ["zero-prime", "ordinary-prime", "zero-warm", "ordinary-warm"],
            "chronological ECS input sequence differs")
    name = question_wire(inputs["name"])
    payload = inputs["udp_limit"]
    expected_addresses = ["192.0.2.10", "192.0.2.20", "192.0.2.10", "192.0.2.20"]
    expected_scopes = [32, 0, None, 0]
    expected_peer_requests = [1, 1, 0, 0]
    cache_zero = {"scope": None, "address": "192.0.2.10", "expired": False}
    cache_global = {"scope": "0.0.0.0/0", "address": "192.0.2.20", "expired": False}
    client_queries = []
    for index, (observed, step) in enumerate(zip(row["rows"], inputs["steps"], strict=True)):
        identifier = inputs["first_id"] + index
        client = step["client_ecs"]
        client_option = ecs_option(ipaddress.IPv4Address(client["address"]), client["source"], 0)
        query = struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 1) + name + opt(payload, client_option)
        require(observed["id"] == step["id"] and observed["query_id"] == identifier
                and bytes.fromhex(observed["query_hex"]) == query,
                "chronological ECS client query differs")
        client_queries.append(observed["query_hex"])
        response = bytes.fromhex(observed["response_hex"])
        ttl = struct.unpack_from("!I", response, 12 + len(name) + 6)[0]
        require((ttl == inputs["ttl"] if index < 2 else inputs["ttl"] - 1 <= ttl <= inputs["ttl"]),
                "chronological ECS response TTL differs")
        answer_address = expected_addresses[index]
        scope = expected_scopes[index]
        response_option = (b"" if scope is None else
                           ecs_option(ipaddress.IPv4Address(client["address"]), client["source"], scope))
        expected_response = (struct.pack("!6H", identifier, 0x8180, 1, 1, 0, 1)
                             + name + answer(answer_address, ttl) + opt(payload, response_option))
        require(response == expected_response
                and observed["response_address"] == answer_address
                and observed["response_scope"] == scope,
                "chronological ECS client answer or scope differs")
        require(observed["peer_requests"] == expected_peer_requests[index]
                and observed["cache"] == ([cache_zero] if index == 0 else [cache_zero, cache_global]),
                "chronological ECS peer count or retained cache differs")
        if index >= 2:
            require(all(observed[key] is None for key in (
                "peer_query_hex", "peer_query_ecs", "peer_requester", "peer_response_hex")),
                "chronological ECS hidden warm peer request")
            continue
        peer_query = bytes.fromhex(observed["peer_query_hex"])
        peer_id = struct.unpack_from("!H", peer_query)[0]
        upstream_option = b"" if index == 0 else client_option
        expected_query = (struct.pack("!6H", peer_id, 0x0100, 1, 0, 0, 1)
                          + name + opt(payload, upstream_option))
        source, port = observed["peer_requester"].rsplit(":", 1)
        require(peer_query == expected_query and source == "127.0.0.1"
                and port.isdecimal() and 0 < int(port) <= 65535
                and observed["peer_query_ecs"] ==
                    (None if index == 0 else "[IPv4 24 0 198.51.100.0]"),
                "chronological ECS upstream request differs")
        peer_reply = step["peer_reply"]
        peer_ecs = peer_reply["ecs"]
        peer_option = (b"" if peer_ecs is None else ecs_option(
            ipaddress.IPv4Address(peer_ecs["address"]), peer_ecs["source"], peer_ecs["scope"]))
        expected_reply = (struct.pack("!6H", peer_id, 0x8180, 1, 1, 0, 1)
                          + name + answer(peer_reply["answer"], inputs["ttl"]) + opt(payload, peer_option))
        require(bytes.fromhex(observed["peer_response_hex"]) == expected_reply,
                "chronological ECS synthetic peer response differs")
    return {"case_id": inputs["case"], "step_ids": [step["id"] for step in inputs["steps"]],
            "client_queries": client_queries,
            "peer_requests": expected_peer_requests,
            "client_addresses": expected_addresses,
            "client_scopes": expected_scopes,
            "retained_cache": [[cache_zero], [cache_zero, cache_global],
                               [cache_zero, cache_global], [cache_zero, cache_global]],
            "source_zero_upstream_ecs": False,
            "ordinary_upstream_ecs_source": 24,
            "quiet_window_ms": inputs["quiet_ms"]}


def compare(run, inputs, input_bytes):
    left, right = load(run, "a"), load(run, "b")
    independent(left, right)
    provenance = {key: left[key] for key in ("runtime", "culture", "assemblies")}
    require(provenance == {key: right[key] for key in provenance},
            "chronological ECS provenance drift")
    result = validate(left, inputs)
    require(result == validate(right, inputs), "chronological ECS independent runs differ")
    for label, mutate in (
        (CONTROLS[0], lambda row: row["rows"][2].update(response_address="192.0.2.20")),
        (CONTROLS[1], lambda row: row["rows"][2].update(response_scope=0)),
        (CONTROLS[2], lambda row: row["rows"][3].update(peer_requests=1)),
        (CONTROLS[3], lambda row: row["rows"][1]["cache"].pop()),
        (CONTROLS[4], lambda row: row["rows"][0].update(peer_query_ecs="[IPv4 0 0 0.0.0.0]")),
        (CONTROLS[5], lambda row: row.update(peer_observer_control=False)),
        (CONTROLS[6], lambda row: row["assemblies"][0].update(sha256="0" * 64)),
    ):
        changed = copy.deepcopy(left)
        mutate(changed)
        try:
            validate(changed, inputs)
        except ValueError:
            pass
        else:
            raise ValueError(f"chronological ECS control accepted: {label}")
    changed = copy.deepcopy(right)
    changed["process"] = left["process"]
    try:
        independent(left, changed)
    except ValueError:
        pass
    else:
        raise ValueError("chronological ECS process identity control accepted")
    return {"provenance": provenance, "input_sha256": hashlib.sha256(input_bytes).hexdigest(),
            "trials": [result], "controls_rejected": CONTROLS}


def validate_reference(report, inputs, input_bytes):
    header = {**report["provenance"], "case_id": inputs["case"],
              "path": "DnsServer UDP/chronological peer fill"}
    validate_provenance(header, inputs, "DnsServer UDP/chronological peer fill")
    require(report["input_sha256"] == hashlib.sha256(input_bytes).hexdigest()
            and report["controls_rejected"] == CONTROLS,
            "chronological ECS submitted provenance differs")
    zero = {"scope": None, "address": "192.0.2.10", "expired": False}
    global_entry = {"scope": "0.0.0.0/0", "address": "192.0.2.20", "expired": False}
    name = question_wire(inputs["name"])
    client_queries = []
    for index, step in enumerate(inputs["steps"]):
        ecs = step["client_ecs"]
        option = ecs_option(ipaddress.IPv4Address(ecs["address"]), ecs["source"], 0)
        client_queries.append((struct.pack("!6H", inputs["first_id"] + index, 0x0100, 1, 0, 0, 1)
                               + name + opt(inputs["udp_limit"], option)).hex())
    expected = {"case_id": inputs["case"], "step_ids": [step["id"] for step in inputs["steps"]],
                "client_queries": client_queries,
                "peer_requests": [1, 1, 0, 0],
                "client_addresses": ["192.0.2.10", "192.0.2.20", "192.0.2.10", "192.0.2.20"],
                "client_scopes": [32, 0, None, 0],
                "retained_cache": [[zero], [zero, global_entry], [zero, global_entry],
                                   [zero, global_entry]],
                "source_zero_upstream_ecs": False,
                "ordinary_upstream_ecs_source": 24,
                "quiet_window_ms": inputs["quiet_ms"]}
    require(report["trials"] == [expected], "chronological ECS submitted trial differs")


if __name__ == "__main__":
    run = Path(sys.argv[1])
    input_bytes = Path(sys.argv[2]).read_bytes()
    inputs = json.loads(input_bytes)
    output = run / "comparison.json"
    output.write_text(json.dumps(compare(run, inputs, input_bytes), indent=2) + "\n")
    print(output)
