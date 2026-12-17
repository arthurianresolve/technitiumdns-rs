#!/usr/bin/env python3
"""Compare a joined UDP caller surviving a TCP stale-route disconnect."""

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
    "joined stale answer changed",
    "joined caller pending observation removed",
    "surviving worker observation removed",
    "extra peer query introduced",
    "warm answer changed",
    "route shadow changed",
    "loaded assembly digest changed",
    "process identity reused",
]


def load(run, capture):
    rows = [json.loads(line) for line in (run / f"{capture}-0" / "reference.jsonl").read_text().splitlines()]
    require(len(rows) == 1, "missing multi-stale joined disconnect observation")
    return rows[0]


def validate(row, inputs):
    require(row["case_ids"] == inputs["case_ids"]
            == ["S05-FORWARD-002", "S05-STALE-002", "S05-SHARING-002"]
            and row["trial"] == inputs["trials"][0]["id"]
            and row["runtime"] == "10.0.16" and row["culture"] == "en-US"
            and row["joined_pending_before_close"] is True
            and row["response_pending_at_close"] is True
            and row["worker_count_after_close"] == 1
            and row["worker_count_after_stale"] == 1
            and row["extra_peer_query_after_join"] is False
            and row["warm_peer_query"] is False,
            "multi-stale joined disconnect caller or worker state differs")
    elapsed = row["joined_elapsed_ms"]
    require(type(elapsed) is int and 350 <= elapsed <= 1200,
            "multi-stale joined disconnect stale wait differs")
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"] for item in row["assemblies"]}
    require(len(row["assemblies"]) == 4 and loaded == expected_assemblies(),
            "multi-stale joined disconnect loaded assembly digest differs")
    client = inputs["client"]
    route = {"client": client, "shadow": f"{client}/32", "public_ecs": False,
             "routes": [{"protocol": "Udp", "endpoint": endpoint, "validation": False}
                        for endpoint in inputs["peers"]]}
    require(row["routes"] == [route] * 4,
            "multi-stale joined disconnect route or shadow differs")
    q = question(inputs)
    peer_ids = {}
    for phase in ("prime", "refresh"):
        observed = row[f"{phase}_peer_queries"]
        require(len(observed) == 2, "multi-stale joined disconnect peer count differs")
        for peer, item in enumerate(observed):
            source, port = item["source"].rsplit(":", 1)
            identifier = item["query_id"]
            require(item["peer"] == peer and source == "127.0.0.1"
                    and port.isdecimal() and 0 < int(port) <= 65535
                    and type(identifier) is int and 0 <= identifier <= 65535,
                    "multi-stale joined disconnect peer attribution differs")
            expected_query = (struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 1)
                              + q + opt())
            require(bytes.fromhex(item["query_hex"]) == expected_query,
                    "multi-stale joined disconnect peer query wire differs")
            peer_ids[phase, peer] = identifier
    for phase, peer, address, ttl in (("prime", 0, "192.0.2.11", inputs["prime_ttl"]),
                                      ("refresh", 1, "192.0.2.22", inputs["refresh_ttl"])):
        identifier = peer_ids[phase, peer]
        reply = (struct.pack("!6H", identifier, 0x8180, 1, 1, 0, 1)
                 + q + answer(address, ttl) + opt())
        require(bytes.fromhex(row[f"{phase}_peer_response_hex"]) == reply,
                "multi-stale joined disconnect synthetic peer reply differs")
    tcp_query = struct.pack("!6H", inputs["first_id"] + 1, 0x0100, 1, 0, 0, 1) + q + opt()
    require(bytes.fromhex(row["tcp_query_hex"]) == struct.pack("!H", len(tcp_query)) + tcp_query,
            "multi-stale joined disconnect TCP request differs")

    ede_text = f'{inputs["name"]} A IN'
    ede_data = struct.pack("!HHH", 15, len(ede_text) + 2, 3) + ede_text.encode()
    for phase, offset, address, ttl, ede in (
        ("prime", 0, "192.0.2.11", inputs["prime_ttl"], []),
        ("joined_stale", 2, "192.0.2.11", inputs["stale_answer_ttl"],
         [{"code": 3, "text": ede_text}]),
        ("warm", 3, "192.0.2.22", inputs["refresh_ttl"], []),
    ):
        exchange = row[phase]
        identifier = inputs["first_id"] + offset
        query_wire = struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 1) + q + opt()
        reply_wire = (struct.pack("!6H", identifier, 0x8180, 1, 1, 0, 1)
                      + q + answer(address, ttl) + opt(ede_data if phase == "joined_stale" else b""))
        require(exchange["query_hex"] == query_wire.hex()
                and exchange["response_hex"] == reply_wire.hex()
                and exchange["rcode"] == 0 and exchange["address"] == address
                and exchange["ttl"] == ttl and exchange["ede"] == ede,
                f"multi-stale joined disconnect {phase} reply differs")
    return {"case_ids": inputs["case_ids"], "trial": inputs["trials"][0]["id"],
            "prime_peer_queries": 2, "refresh_peer_queries": 2,
            "joined_pending_before_close": True,
            "worker_pending_after_close": True,
            "worker_pending_after_stale": True,
            "extra_peer_queries_after_join": 0,
            "stale_address": "192.0.2.11", "stale_ttl": inputs["stale_answer_ttl"],
            "stale_ede": 3, "warm_address": "192.0.2.22",
            "warm_ttl": inputs["refresh_ttl"], "warm_peer_queries": 0}


def compare(run, inputs):
    left = load(run, "a")
    right = load(run, "b")
    require(type(left["process"]) is int and type(right["process"]) is int
            and left["process"] > 0 and right["process"] > 0
            and left["process"] != right["process"],
            "multi-stale joined disconnect process identity reused")
    provenance = {key: left[key] for key in ("runtime", "culture", "assemblies")}
    require(provenance == {key: right[key] for key in provenance},
            "multi-stale joined disconnect provenance drift")
    result = validate(left, inputs)
    require(result == validate(right, inputs),
            "multi-stale joined disconnect independent captures differ")
    for label, mutate in (
        (CONTROLS[0], lambda row: row.update(tcp_query_hex="0000" + row["tcp_query_hex"][4:])),
        (CONTROLS[1], lambda row: row["joined_stale"].update(address="192.0.2.99")),
        (CONTROLS[2], lambda row: row.update(joined_pending_before_close=False)),
        (CONTROLS[3], lambda row: row.update(worker_count_after_stale=0)),
        (CONTROLS[4], lambda row: row.update(extra_peer_query_after_join=True)),
        (CONTROLS[5], lambda row: row["warm"].update(address="192.0.2.11")),
        (CONTROLS[6], lambda row: row["routes"][2].update(shadow="127.0.0.99/32")),
        (CONTROLS[7], lambda row: row["assemblies"][0].update(sha256="0" * 64)),
    ):
        changed = copy.deepcopy(left)
        mutate(changed)
        try:
            validate(changed, inputs)
        except ValueError:
            pass
        else:
            raise ValueError(f"multi-stale joined disconnect control accepted: {label}")
    changed = copy.deepcopy(right)
    changed["process"] = left["process"]
    try:
        require(changed["process"] != left["process"],
                "multi-stale joined disconnect process identity reused")
    except ValueError:
        pass
    else:
        raise ValueError("multi-stale joined disconnect process identity control accepted")
    return {"provenance": provenance, "trials": [result], "controls_rejected": CONTROLS}


def validate_reference(report, inputs):
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"]
              for item in report["provenance"]["assemblies"]}
    require(len(report["provenance"]["assemblies"]) == 4
            and loaded == expected_assemblies()
            and report["provenance"]["runtime"] == "10.0.16"
            and report["provenance"]["culture"] == "en-US",
            "multi-stale joined disconnect submitted provenance differs")
    require(report["controls_rejected"] == CONTROLS,
            "multi-stale joined disconnect submitted controls differ")
    expected = {"case_ids": inputs["case_ids"], "trial": inputs["trials"][0]["id"],
                "prime_peer_queries": 2, "refresh_peer_queries": 2,
                "joined_pending_before_close": True,
                "worker_pending_after_close": True,
                "worker_pending_after_stale": True,
                "extra_peer_queries_after_join": 0,
                "stale_address": "192.0.2.11", "stale_ttl": inputs["stale_answer_ttl"],
                "stale_ede": 3, "warm_address": "192.0.2.22",
                "warm_ttl": inputs["refresh_ttl"], "warm_peer_queries": 0}
    require(report["trials"] == [expected],
            "multi-stale joined disconnect submitted trial differs")


if __name__ == "__main__":
    run = Path(sys.argv[1])
    inputs = json.loads(Path(sys.argv[2]).read_text())
    result = compare(run, inputs)
    output = run / "comparison.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(output)
