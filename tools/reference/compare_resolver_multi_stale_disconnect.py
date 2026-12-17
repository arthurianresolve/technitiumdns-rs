#!/usr/bin/env python3
"""Compare original two-target stale work after its sole TCP caller closes."""

import copy
import json
from pathlib import Path
import struct
import sys

from compare_policy_lists import require
from compare_resolver_multi_stale import answer, opt
from compare_resolver_views import expected_assemblies, question


CONTROLS = [
    "disconnected TCP request changed",
    "refresh peer query removed",
    "surviving worker observation removed",
    "warm answer changed",
    "route shadow changed",
    "loaded assembly digest changed",
    "process identity reused",
]


def load(run, capture):
    path = run / f"{capture}-0" / "reference.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    require(len(rows) == 1, "missing multi-stale disconnect observation")
    return rows[0]


def validate(row, inputs):
    require(row["case_ids"] == inputs["case_ids"]
            == ["S05-FORWARD-002", "S05-STALE-002", "S05-SHARING-002"]
            and row["trial"] == inputs["trials"][0]["id"]
            and row["runtime"] == "10.0.16" and row["culture"] == "en-US"
            and row["response_pending_at_disconnect"] is True
            and row["worker_count_after_disconnect"] == 1
            and row["warm_peer_query"] is False,
            "multi-stale disconnect case or worker state differs")
    elapsed = row["worker_observed_after_ms"]
    require(type(elapsed) is int
            and inputs["client_timeout_ms"] <= elapsed < inputs["forwarder_timeout_ms"],
            "multi-stale disconnect worker observation time differs")
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"] for item in row["assemblies"]}
    require(len(row["assemblies"]) == 4 and loaded == expected_assemblies(),
            "multi-stale disconnect loaded assembly digest differs")
    client = inputs["client"]
    route = {"client": client, "shadow": f"{client}/32", "public_ecs": False,
             "routes": [{"protocol": "Udp", "endpoint": endpoint, "validation": False}
                        for endpoint in inputs["peers"]]}
    require(row["routes"] == [route, route, route],
            "multi-stale disconnect route or shadow differs")
    q = question(inputs)
    peer_ids = {}
    for phase in ("prime", "refresh"):
        observed = row[f"{phase}_peer_queries"]
        require(len(observed) == 2, "multi-stale disconnect peer query count differs")
        for peer, item in enumerate(observed):
            source, port = item["source"].rsplit(":", 1)
            identifier = item["query_id"]
            require(item["peer"] == peer and source == "127.0.0.1"
                    and port.isdecimal() and 0 < int(port) <= 65535
                    and type(identifier) is int and 0 <= identifier <= 65535,
                    "multi-stale disconnect peer attribution differs")
            expected_query = (struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 1)
                              + q + opt())
            require(bytes.fromhex(item["query_hex"]) == expected_query,
                    "multi-stale disconnect peer query wire differs")
            peer_ids[phase, peer] = identifier
    for phase, peer, address, ttl in (("prime", 0, "192.0.2.11", inputs["prime_ttl"]),
                                      ("refresh", 1, "192.0.2.22", inputs["refresh_ttl"])):
        identifier = peer_ids[phase, peer]
        reply = (struct.pack("!6H", identifier, 0x8180, 1, 1, 0, 1)
                 + q + answer(address, ttl) + opt())
        require(bytes.fromhex(row[f"{phase}_peer_response_hex"]) == reply,
                "multi-stale disconnect synthetic peer reply differs")
    tcp_query = struct.pack("!6H", inputs["first_id"] + 1, 0x0100, 1, 0, 0, 1) + q + opt()
    framed = struct.pack("!H", len(tcp_query)) + tcp_query
    require(bytes.fromhex(row["tcp_query_hex"]) == framed,
            "multi-stale disconnect TCP request differs")
    for phase, offset, address, ttl in (("prime", 0, "192.0.2.11", inputs["prime_ttl"]),
                                        ("warm", 2, "192.0.2.22", inputs["refresh_ttl"])):
        item = row[phase]
        identifier = inputs["first_id"] + offset
        query_wire = struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 1) + q + opt()
        reply_wire = (struct.pack("!6H", identifier, 0x8180, 1, 1, 0, 1)
                      + q + answer(address, ttl) + opt())
        require(item["query_hex"] == query_wire.hex()
                and item["response_hex"] == reply_wire.hex()
                and item["rcode"] == 0 and item["address"] == address
                and item["ttl"] == ttl and item["ede"] == [],
                f"multi-stale disconnect {phase} client reply differs")
    return {"case_ids": inputs["case_ids"], "trial": inputs["trials"][0]["id"],
            "prime_peer_queries": 2, "refresh_peer_queries": 2,
            "response_pending_at_disconnect": True,
            "worker_pending_after_client_timeout": True,
            "prime_address": "192.0.2.11", "prime_ttl": inputs["prime_ttl"],
            "warm_address": "192.0.2.22", "warm_ttl": inputs["refresh_ttl"],
            "warm_peer_queries": 0}


def compare(run, inputs):
    left = load(run, "a")
    right = load(run, "b")
    require(type(left["process"]) is int and type(right["process"]) is int
            and left["process"] > 0 and right["process"] > 0
            and left["process"] != right["process"],
            "multi-stale disconnect process identity reused")
    provenance = {key: left[key] for key in ("runtime", "culture", "assemblies")}
    require(provenance == {key: right[key] for key in provenance},
            "multi-stale disconnect provenance drift")
    result = validate(left, inputs)
    require(result == validate(right, inputs),
            "multi-stale disconnect independent captures differ")
    for label, mutate in (
        (CONTROLS[0], lambda row: row.update(tcp_query_hex="0000" + row["tcp_query_hex"][4:])),
        (CONTROLS[1], lambda row: row["refresh_peer_queries"].pop()),
        (CONTROLS[2], lambda row: row.update(worker_count_after_disconnect=0)),
        (CONTROLS[3], lambda row: row["warm"].update(address="192.0.2.11")),
        (CONTROLS[4], lambda row: row["routes"][1].update(shadow="127.0.0.99/32")),
        (CONTROLS[5], lambda row: row["assemblies"][0].update(sha256="0" * 64)),
    ):
        changed = copy.deepcopy(left)
        mutate(changed)
        try:
            validate(changed, inputs)
        except ValueError:
            pass
        else:
            raise ValueError(f"multi-stale disconnect control accepted: {label}")
    changed = copy.deepcopy(right)
    changed["process"] = left["process"]
    try:
        require(changed["process"] != left["process"],
                "multi-stale disconnect process identity reused")
    except ValueError:
        pass
    else:
        raise ValueError("multi-stale disconnect process identity control accepted")
    return {"provenance": provenance, "trials": [result], "controls_rejected": CONTROLS}


def validate_reference(report, inputs):
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"]
              for item in report["provenance"]["assemblies"]}
    require(len(report["provenance"]["assemblies"]) == 4
            and loaded == expected_assemblies()
            and report["provenance"]["runtime"] == "10.0.16"
            and report["provenance"]["culture"] == "en-US",
            "multi-stale disconnect submitted provenance differs")
    require(report["controls_rejected"] == CONTROLS,
            "multi-stale disconnect submitted controls differ")
    expected = {"case_ids": inputs["case_ids"], "trial": inputs["trials"][0]["id"],
                "prime_peer_queries": 2, "refresh_peer_queries": 2,
                "response_pending_at_disconnect": True,
                "worker_pending_after_client_timeout": True,
                "prime_address": "192.0.2.11", "prime_ttl": inputs["prime_ttl"],
                "warm_address": "192.0.2.22", "warm_ttl": inputs["refresh_ttl"],
                "warm_peer_queries": 0}
    require(report["trials"] == [expected],
            "multi-stale disconnect submitted trial differs")


if __name__ == "__main__":
    run = Path(sys.argv[1])
    inputs = json.loads(Path(sys.argv[2]).read_text())
    result = compare(run, inputs)
    output = run / "comparison.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(output)
