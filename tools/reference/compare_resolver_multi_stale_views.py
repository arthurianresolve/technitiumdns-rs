#!/usr/bin/env python3
"""Compare independent original two-view stale route captures."""

import copy
import hashlib
import json
from pathlib import Path
import struct
import sys

from compare_policy_lists import require
from compare_resolver_multi_stale import answer, opt
from compare_resolver_views import expected_assemblies, question


CONTROLS = [
    "second-view prime answer changed",
    "refresh peer query removed",
    "warm view answer crossed",
    "stale diagnostic removed",
    "view shadow changed",
    "loaded assembly digest changed",
    "process identity reused",
]


def load(run, capture, index):
    path = run / f"{capture}-{index}" / "reference.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    require(len(rows) == 1, "missing multi-stale views observation")
    return rows[0]


def validate(row, inputs, trial):
    order = trial["order"]
    require(row["case_ids"] == inputs["case_ids"]
            == ["S05-FORWARD-002", "S05-STALE-002", "S05-VIEW-002"]
            and row["trial"] == trial["id"] and row["order"] == order
            and row["runtime"] == "10.0.16" and row["culture"] == "en-US",
            "multi-stale views case identity differs")
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"] for item in row["assemblies"]}
    require(len(row["assemblies"]) == 4 and loaded == expected_assemblies(),
            "multi-stale views loaded assembly digest differs")
    require(len(row["views"]) == 2 and [item["client_index"] for item in row["views"]] == order,
            "multi-stale views trial order differs")
    q = question(inputs)
    routes = [{"protocol": "Udp", "endpoint": endpoint, "validation": False}
              for endpoint in inputs["peers"]]
    clients = [client.split(":", 1)[0] for client in inputs["clients"]]
    selected = lambda view: {"client": clients[view], "shadow": f"{clients[view]}/32",
                             "public_ecs": False, "routes": routes}
    require(row["routes"] == [selected(view) for view in order]
            + [selected(view) for view in order for _ in range(2)],
            "multi-stale views route or shadow differs")

    normalized = []
    for rank, item in enumerate(row["views"]):
        view = order[rank]
        old_address = f"192.0.2.{11 + view}"
        new_address = f"192.0.2.{21 + view}"
        require(item["stale_before_release"] is True and item["warm_peer_query"] is False,
                "multi-stale views refresh or warm observation differs")
        peer_ids = {}
        for phase in ("prime", "refresh"):
            observed = item[f"{phase}_peer_queries"]
            require(len(observed) == 2, "multi-stale views peer query count differs")
            for peer, query in enumerate(observed):
                source, port = query["source"].rsplit(":", 1)
                identifier = query["query_id"]
                require(query["peer"] == peer and source == "127.0.0.1"
                        and port.isdecimal() and 0 < int(port) <= 65535
                        and type(identifier) is int and 0 <= identifier <= 65535,
                        "multi-stale views peer attribution differs")
                expected_query = (struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 1)
                                  + q + opt())
                require(bytes.fromhex(query["query_hex"]) == expected_query,
                        "multi-stale views peer query wire differs")
                peer_ids[phase, peer] = identifier
        for phase, address, ttl in (("prime", old_address, inputs["prime_ttl"]),
                                    ("refresh", new_address, inputs["refresh_ttl"])):
            identifier = peer_ids[phase, view]
            reply = (struct.pack("!6H", identifier, 0x8180, 1, 1, 0, 1)
                     + q + answer(address, ttl) + opt())
            require(bytes.fromhex(item[f"{phase}_peer_response_hex"]) == reply,
                    "multi-stale views synthetic peer reply differs")
        ede_text = f'{inputs["name"]} A IN'
        ede_data = struct.pack("!HHH", 15, len(ede_text) + 2, 3) + ede_text.encode()
        for offset, (phase, address, ttl, ede) in enumerate((
            ("prime", old_address, inputs["prime_ttl"], []),
            ("stale", old_address, inputs["stale_answer_ttl"],
             [{"code": 3, "text": ede_text}]),
            ("warm", new_address, inputs["refresh_ttl"], []),
        )):
            exchange = item[phase]
            identifier = inputs["first_id"] + rank * 3 + offset
            client_query = struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 1) + q + opt()
            client_reply = (struct.pack("!6H", identifier, 0x8180, 1, 1, 0, 1)
                            + q + answer(address, ttl) + opt(ede_data if phase == "stale" else b""))
            require(exchange["query_hex"] == client_query.hex()
                    and exchange["response_hex"] == client_reply.hex()
                    and exchange["rcode"] == 0 and exchange["address"] == address
                    and exchange["ttl"] == ttl and exchange["ede"] == ede,
                    f"multi-stale views {phase} reply differs")
            require(type(exchange["elapsed_ms"]) is int
                    and 0 <= exchange["elapsed_ms"] < inputs["client_timeout_ms"],
                    "multi-stale views client timing invalid")
        require(500 <= item["stale"]["elapsed_ms"] <= 1200,
                "multi-stale views stale wait differs")
        normalized.append({
            "client_index": view, "client_address": clients[view],
            "prime_peer_queries": 2, "refresh_peer_queries": 2,
            "prime_address": old_address, "stale_address": old_address,
            "stale_ttl": inputs["stale_answer_ttl"], "stale_ede": 3,
            "warm_address": new_address, "warm_ttl": inputs["refresh_ttl"],
            "warm_peer_queries": 0,
        })
    return {"case_ids": inputs["case_ids"], "trial": trial["id"],
            "order": order, "views": normalized}


def compare(run, inputs):
    processes = set()
    provenance = None
    trials = []
    for index, trial in enumerate(inputs["trials"]):
        observations = []
        for capture in ("a", "b"):
            row = load(run, capture, index)
            pid = row["process"]
            require(type(pid) is int and pid > 0 and pid not in processes,
                    "multi-stale views process identity reused")
            processes.add(pid)
            current = {key: row[key] for key in ("runtime", "culture", "assemblies")}
            if provenance is None:
                provenance = current
            require(current == provenance, "multi-stale views provenance drift")
            observations.append(validate(row, inputs, trial))
        require(observations[0] == observations[1],
                "multi-stale views independent captures differ")
        trials.append(observations[0])
    require(len(processes) == 2 * len(inputs["trials"]),
            "multi-stale views process count differs")

    baseline = load(run, "a", 0)
    for label, mutate in (
        (CONTROLS[0], lambda row: row["views"][1]["prime"].update(address="192.0.2.99")),
        (CONTROLS[1], lambda row: row["views"][0]["refresh_peer_queries"].pop()),
        (CONTROLS[2], lambda row: row["views"][1]["warm"].update(address="192.0.2.21")),
        (CONTROLS[3], lambda row: row["views"][0]["stale"].update(ede=[])),
        (CONTROLS[4], lambda row: row["routes"][2].update(shadow="127.0.0.99/32")),
        (CONTROLS[5], lambda row: row["assemblies"][0].update(sha256="0" * 64)),
    ):
        changed = copy.deepcopy(baseline)
        mutate(changed)
        try:
            validate(changed, inputs, inputs["trials"][0])
        except ValueError:
            pass
        else:
            raise ValueError(f"multi-stale views control accepted: {label}")
    changed = copy.deepcopy(load(run, "b", 0))
    changed["process"] = baseline["process"]
    try:
        require(changed["process"] != baseline["process"],
                "multi-stale views process identity reused")
    except ValueError:
        pass
    else:
        raise ValueError("multi-stale views process identity control accepted")
    return {"provenance": provenance, "trials": trials, "controls_rejected": CONTROLS}


def validate_reference(report, inputs):
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"]
              for item in report["provenance"]["assemblies"]}
    require(len(report["provenance"]["assemblies"]) == 4
            and loaded == expected_assemblies()
            and report["provenance"]["runtime"] == "10.0.16"
            and report["provenance"]["culture"] == "en-US",
            "multi-stale views submitted provenance differs")
    require(report["controls_rejected"] == CONTROLS,
            "multi-stale views submitted controls differ")
    expected = [{"case_ids": inputs["case_ids"], "trial": trial["id"],
                 "order": trial["order"], "views": [{
                     "client_index": view,
                     "client_address": inputs["clients"][view].split(":", 1)[0],
                     "prime_peer_queries": 2, "refresh_peer_queries": 2,
                     "prime_address": f"192.0.2.{11 + view}",
                     "stale_address": f"192.0.2.{11 + view}",
                     "stale_ttl": inputs["stale_answer_ttl"], "stale_ede": 3,
                     "warm_address": f"192.0.2.{21 + view}",
                     "warm_ttl": inputs["refresh_ttl"], "warm_peer_queries": 0,
                 } for view in trial["order"]]}
                for trial in inputs["trials"]]
    require(report["trials"] == expected,
            "multi-stale views submitted trial differs")


if __name__ == "__main__":
    run = Path(sys.argv[1])
    inputs = json.loads(Path(sys.argv[2]).read_text())
    result = compare(run, inputs)
    output = run / "comparison.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(output)
