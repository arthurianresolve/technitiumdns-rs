#!/usr/bin/env python3
"""Compare pinned concurrent Advanced Forwarding peers in isolated processes."""

import copy
import ipaddress
import json
from pathlib import Path
import struct
import sys

from compare_policy_lists import require
from compare_resolver_views import expected_assemblies, question


CONTROLS = (
    "selected route peer changed",
    "second peer query removed",
    "client answer changed",
    "loaded assembly digest changed",
    "process identity reused",
)


def load(run, capture, index):
    rows = [json.loads(line) for line in (run / f"{capture}-{index}" / "reference.jsonl").read_text().splitlines()]
    require(len(rows) == 1, "missing multi-target reference observation")
    return rows[0]


def validate(row, inputs, trial):
    all_fail_ede = trial.get("all_fail_ede", False)
    require(row["case_id"] == trial["case_id"] == "S05-FORWARD-002"
            and row["scenario"] == trial["scenario"]
            and row["first_fails"] is trial["first_fails"]
            and row["all_fail_ede"] is all_fail_ede
            and row["fast_peer"] == trial["fast_peer"]
            and row["both_peers_held"] is True
            and row["runtime"] == "10.0.16" and row["culture"] == "en-US",
            "multi-target provenance or held-peer observation differs")
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"] for item in row["assemblies"]}
    require(len(row["assemblies"]) == 4 and loaded == expected_assemblies(),
            "multi-target loaded assembly digest differs")
    client = inputs["client"].split(":", 1)[0]
    peers = inputs["peers"]
    expected_route = {
        "client": client, "shadow": f"{client}/32", "public_ecs": False,
        "routes": [{"protocol": "Udp", "endpoint": peer, "validation": False} for peer in peers],
    }
    require(row["route"] == expected_route, "multi-target selected route peer changed")
    queries = row["peer_queries"]
    require(len(queries) == 2, "multi-target second peer query removed")
    expected_question = question(inputs)
    query_ids = []
    for peer, observed in zip(peers, queries, strict=True):
        source, port = observed["source"].rsplit(":", 1)
        require(observed["peer"] == peer and source == "127.0.0.1"
                and port.isdecimal() and 0 < int(port) <= 65535,
                "multi-target query peer or source differs")
        query_id = observed["query_id"]
        require(type(query_id) is int and 0 <= query_id <= 65535,
                "multi-target upstream ID invalid")
        query_ids.append(query_id)
        expected = (struct.pack("!6H", query_id, 0x0100, 1, 0, 0, 1)
                    + expected_question + struct.pack("!BHHIH", 0, 41, 1232, 0, 0))
        require(bytes.fromhex(observed["query_hex"]) == expected,
                "multi-target upstream query wire differs")

    reply_order = ([(0, 2), (1, 5)] if all_fail_ede else
                   [(0, 2), (1, 0)] if trial["first_fails"] else [(trial["fast_peer"], 0)])
    replies = row["peer_replies"]
    require(len(replies) == len(reply_order), "multi-target peer reply count differs")
    for observed, (peer_index, rcode) in zip(replies, reply_order, strict=True):
        answer = b""
        if rcode == 0:
            answer = (b"\xc0\x0c\x00\x01\x00\x01" + struct.pack("!IH", 60, 4)
                      + ipaddress.IPv4Address(f"192.0.2.{peer_index + 11}").packed)
        opt = b""
        if all_fail_ede:
            data = struct.pack("!H", 22 + peer_index) + f"peer-{peer_index}".encode()
            opt = (struct.pack("!BHHIH", 0, 41, 1232, 0, len(data) + 4)
                   + struct.pack("!HH", 15, len(data)) + data)
        expected = (struct.pack("!6H", query_ids[peer_index], 0x8180 | rcode, 1,
                                int(rcode == 0), 0, int(all_fail_ede))
                    + expected_question + answer + opt)
        require(observed["peer"] == peers[peer_index] and observed["rcode"] == rcode
                and bytes.fromhex(observed["response_hex"]) == expected,
                "multi-target synthetic peer reply differs")

    response = row["client_response"]
    if all_fail_ede:
        name = inputs["name"]
        ede = [
            {"code": 23, "text": "peer-1"},
            {"code": 22, "text": f"{peers[1]} returned RCODE=Refused for {name}. A IN"},
            {"code": 13, "text": f"{name}. A IN"},
            {"code": 22, "text": "peer-0"},
            {"code": 22, "text": f"{peers[0]} returned RCODE=ServerFailure for {name}. A IN"},
        ]
        options = b"".join(struct.pack("!HHH", 15, len(item["text"].encode()) + 2, item["code"])
                           + item["text"].encode() for item in ede)
        expected_response = (struct.pack("!6H", trial["query_id"], 0x8182, 1, 0, 0, 1)
                             + expected_question + struct.pack("!BHHIH", 0, 41, 1232, 0, len(options))
                             + options)
        require(response == {"rcode": 2, "address": None, "ttl": None, "ede": ede,
                             "response_hex": expected_response.hex()},
                "multi-target all-failure client diagnostics changed")
        return {"case_id": trial["case_id"], "scenario": trial["scenario"],
                "both_peers_held": True, "peer_count": 2,
                "peer_reply_order": reply_order, "winner": None,
                "client_address": None, "client_ttl": None, "rcode": 2, "ede": ede}
    winner = 1 if trial["first_fails"] else trial["fast_peer"]
    address = f"192.0.2.{winner + 11}"
    expected_response = (struct.pack("!6H", trial["query_id"], 0x8180, 1, 1, 0, 0)
                         + expected_question + b"\xc0\x0c\x00\x01\x00\x01"
                         + struct.pack("!IH", 60, 4) + ipaddress.IPv4Address(address).packed)
    require(response["rcode"] == 0 and response["address"] == address and response["ttl"] == 60
            and response["ede"] == []
            and bytes.fromhex(response["response_hex"]) == expected_response,
            "multi-target client answer changed")
    return {"case_id": trial["case_id"], "scenario": trial["scenario"],
            "both_peers_held": True, "peer_count": 2,
            "peer_reply_order": reply_order, "winner": winner,
            "client_address": address, "client_ttl": 60}


def compare(run, inputs):
    used = set()
    trials = []
    provenance = None
    for index, trial in enumerate(inputs["trials"]):
        rows = [load(run, capture, index) for capture in ("a", "b")]
        normalized = []
        for row in rows:
            pid = row["process"]
            require(type(pid) is int and pid > 0 and pid not in used,
                    "multi-target process identity reused")
            used.add(pid)
            current = {key: row[key] for key in ("runtime", "culture", "assemblies")}
            if provenance is None:
                provenance = current
            require(current == provenance, "multi-target reference provenance drift")
            normalized.append(validate(row, inputs, trial))
        require(normalized[0] == normalized[1], "multi-target independent captures differ")
        trials.append(normalized[0])
    require(len(used) == 2 * len(inputs["trials"]), "multi-target case membership differs")

    row = load(run, "a", 0)
    for control, mutate in (
        (CONTROLS[0], lambda item: item["route"]["routes"][0].update(endpoint="127.0.0.99:53")),
        (CONTROLS[1], lambda item: item["peer_queries"].pop()),
        (CONTROLS[2], lambda item: item["client_response"].update(address="192.0.2.99")),
        (CONTROLS[3], lambda item: item["assemblies"][0].update(sha256="0" * 64)),
    ):
        changed = copy.deepcopy(row)
        mutate(changed)
        try:
            validate(changed, inputs, inputs["trials"][0])
        except ValueError:
            pass
        else:
            raise ValueError(f"multi-target control accepted: {control}")
    changed = copy.deepcopy(load(run, "b", 0))
    changed["process"] = row["process"]
    try:
        compare_processes(row, changed)
    except ValueError:
        pass
    else:
        raise ValueError("multi-target process identity control accepted")
    return {"provenance": provenance, "trials": trials, "controls_rejected": list(CONTROLS)}


def compare_processes(first, second):
    require(first["process"] != second["process"], "multi-target process identity reused")


def validate_report(report, inputs):
    require(report["controls_rejected"] == list(CONTROLS), "multi-target controls differ")
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"]
              for item in report["provenance"]["assemblies"]}
    require(len(loaded) == 4 and loaded == expected_assemblies()
            and report["provenance"]["runtime"] == "10.0.16"
            and report["provenance"]["culture"] == "en-US",
            "multi-target submitted provenance differs")
    require(len(report["trials"]) == len(inputs["trials"]), "multi-target submitted trial count differs")
    for observed, trial in zip(report["trials"], inputs["trials"], strict=True):
        if trial.get("all_fail_ede", False):
            peers = inputs["peers"]
            name = inputs["name"]
            ede = [
                {"code": 23, "text": "peer-1"},
                {"code": 22, "text": f"{peers[1]} returned RCODE=Refused for {name}. A IN"},
                {"code": 13, "text": f"{name}. A IN"},
                {"code": 22, "text": "peer-0"},
                {"code": 22, "text": f"{peers[0]} returned RCODE=ServerFailure for {name}. A IN"},
            ]
            require(observed == {"case_id": trial["case_id"], "scenario": trial["scenario"],
                    "both_peers_held": True, "peer_count": 2,
                    "peer_reply_order": [[0, 2], [1, 5]], "winner": None,
                    "client_address": None, "client_ttl": None, "rcode": 2, "ede": ede},
                    "multi-target all-failure report differs")
            continue
        winner = 1 if trial["first_fails"] else trial["fast_peer"]
        reply_order = [[0, 2], [1, 0]] if trial["first_fails"] else [[winner, 0]]
        require(observed == {"case_id": trial["case_id"], "scenario": trial["scenario"],
                "both_peers_held": True, "peer_count": 2,
                "peer_reply_order": reply_order, "winner": winner,
                "client_address": f"192.0.2.{winner + 11}", "client_ttl": 60},
                "multi-target submitted trial differs")


if __name__ == "__main__":
    root = Path(sys.argv[1])
    inputs = json.loads(Path(sys.argv[2]).read_text())
    result = compare(root, inputs)
    output = root / "comparison.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(output)
