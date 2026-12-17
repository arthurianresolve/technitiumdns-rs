#!/usr/bin/env python3
"""Compare pinned two-target stale A to NXDOMAIN transitions."""

import copy
import json
from pathlib import Path
import struct
import sys

from compare_policy_lists import require
from compare_resolver_multi_stale import answer, load, opt
from compare_resolver_views import expected_assemblies, question


CONTROLS = [
    "stale answer changed",
    "refresh peer query removed",
    "selected negative peer changed",
    "synthetic SOA changed",
    "warm NXDOMAIN changed",
    "warm peer activity introduced",
    "loaded assembly digest changed",
    "process identity reused",
]


def negative_answer(inputs):
    name = inputs["name"].split(".")
    zone = inputs["negative_zone"].split(".")
    require(len(name) > len(zone) and name[-len(zone):] == zone,
            "multi-stale negative zone is not a question suffix")
    offset = 12 + sum(1 + len(label.encode()) for label in name[:-len(zone)])
    require(offset < 0x4000, "multi-stale negative compression pointer invalid")
    pointer = struct.pack("!H", 0xC000 | offset)
    ttl = inputs["refresh_ttl"]
    rdata = (b"\x02ns" + pointer + b"\x0ahostmaster" + pointer
             + struct.pack("!5I", 2, 60, 60, 600, ttl))
    return pointer + struct.pack("!HHIH", 6, 1, ttl, len(rdata)) + rdata


def validate(row, inputs, trial):
    winner = trial["refresh_winner"]
    name = inputs["name"]
    require(row["case_ids"] == inputs["case_ids"] == ["S05-FORWARD-002", "S05-STALE-002"]
            and row["trial"] == trial["id"] and row["refresh_winner"] == winner
            and trial["negative_kind"] == "nxdomain-after-stale"
            and row["runtime"] == "10.0.16" and row["culture"] == "en-US"
            and row["stale_before_release"] is True
            and row["warm_peer_query"] is False,
            "multi-stale negative case or phase differs")
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"] for item in row["assemblies"]}
    require(len(row["assemblies"]) == 4 and loaded == expected_assemblies(),
            "multi-stale negative assembly digest differs")
    client = inputs["client"].split(":", 1)[0]
    route = {
        "client": client, "shadow": f"{client}/32", "public_ecs": False,
        "routes": [{"protocol": "Udp", "endpoint": endpoint, "validation": False}
                   for endpoint in inputs["peers"]],
    }
    require(row["routes"] == [route, route, route],
            "multi-stale negative route differs")
    q = question(inputs)
    peer_ids = {}
    for phase in ("prime", "refresh"):
        observed = row[f"{phase}_peer_queries"]
        require(len(observed) == 2, "multi-stale negative peer query count differs")
        for index, item in enumerate(observed):
            source, port = item["source"].rsplit(":", 1)
            ident = item["query_id"]
            require(item["peer"] == index and source == "127.0.0.1"
                    and port.isdecimal() and 0 < int(port) <= 65535
                    and type(ident) is int and 0 <= ident <= 65535,
                    "multi-stale negative peer identity differs")
            expected = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 1) + q + opt()
            require(bytes.fromhex(item["query_hex"]) == expected,
                    "multi-stale negative peer query wire differs")
            peer_ids[phase, index] = ident
    prime_peer_reply = (struct.pack("!6H", peer_ids["prime", 0], 0x8180, 1, 1, 0, 1)
                        + q + answer("192.0.2.11", inputs["prime_ttl"]) + opt())
    negative_rr = negative_answer(inputs)
    refresh_peer_reply = (struct.pack("!6H", peer_ids["refresh", winner], 0x8183, 1, 0, 1, 1)
                          + q + negative_rr + opt())
    require(bytes.fromhex(row["prime_peer_response_hex"]) == prime_peer_reply
            and bytes.fromhex(row["refresh_peer_response_hex"]) == refresh_peer_reply,
            "multi-stale negative synthetic peer reply differs")

    ede_text = f"{name} A IN"
    encoded = ede_text.encode()
    ede = struct.pack("!HHH", 15, len(encoded) + 2, 3) + encoded
    phases = (
        ("prime", 0, "192.0.2.11", inputs["prime_ttl"], [], b"", []),
        ("refresh", 0, "192.0.2.11", inputs["stale_answer_ttl"],
         [{"code": 3, "text": ede_text}], ede, []),
        ("warm", 3, None, None, [], b"",
         [{"type": 6, "ttl": inputs["refresh_ttl"], "serial": 2}]),
    )
    for offset, (phase, rcode, address_value, ttl, typed_ede, ede_wire, authority) in enumerate(phases):
        item = row[phase]
        ident = inputs["first_id"] + offset
        query_wire = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 1) + q + opt()
        if phase == "warm":
            reply_wire = struct.pack("!6H", ident, 0x8183, 1, 0, 1, 1) + q + negative_rr + opt()
        else:
            reply_wire = (struct.pack("!6H", ident, 0x8180, 1, 1, 0, 1)
                          + q + answer(address_value, ttl) + opt(ede_wire))
        require(item["query_hex"] == query_wire.hex()
                and item["response_hex"] == reply_wire.hex()
                and item["rcode"] == rcode and item["address"] == address_value
                and item["ttl"] == ttl and item["ede"] == typed_ede
                and item["authority"] == authority,
                f"multi-stale negative {phase} client reply differs")
        require(type(item["elapsed_ms"]) is int and 0 <= item["elapsed_ms"] < 2500,
                "multi-stale negative client timing invalid")
    require(500 <= row["refresh"]["elapsed_ms"] <= 1200,
            "multi-stale negative wait did not reach pinned interval")
    return {
        "case_ids": inputs["case_ids"], "trial": trial["id"],
        "refresh_winner": winner, "prime_peer_queries": 2,
        "refresh_peer_queries": 2, "stale_before_release": True,
        "stale_address": "192.0.2.11", "stale_ttl": inputs["stale_answer_ttl"],
        "stale_ede": 3, "warm_rcode": 3, "warm_soa_ttl": inputs["refresh_ttl"],
        "warm_soa_serial": 2, "warm_peer_queries": 0,
    }


def compare(run, inputs):
    processes = set()
    provenance = None
    trials = []
    for index, trial in enumerate(inputs["trials"]):
        values = []
        for capture in ("a", "b"):
            row = load(run, capture, index)
            pid = row["process"]
            require(type(pid) is int and pid > 0 and pid not in processes,
                    "multi-stale negative process identity reused")
            processes.add(pid)
            current = {key: row[key] for key in ("runtime", "culture", "assemblies")}
            if provenance is None:
                provenance = current
            require(current == provenance, "multi-stale negative provenance drift")
            values.append(validate(row, inputs, trial))
        require(values[0] == values[1], "multi-stale negative independent captures differ")
        trials.append(values[0])
    require(len(processes) == 2 * len(inputs["trials"]),
            "multi-stale negative process count differs")

    baseline = load(run, "a", 1)
    for label, mutate in (
        (CONTROLS[0], lambda row: row["refresh"].update(address="192.0.2.99")),
        (CONTROLS[1], lambda row: row["refresh_peer_queries"].pop()),
        (CONTROLS[2], lambda row: row.update(refresh_winner=0)),
        (CONTROLS[3], lambda row: row.update(refresh_peer_response_hex="00")),
        (CONTROLS[4], lambda row: row["warm"].update(rcode=0)),
        (CONTROLS[5], lambda row: row.update(warm_peer_query=True)),
        (CONTROLS[6], lambda row: row["assemblies"][0].update(sha256="0" * 64)),
    ):
        changed = copy.deepcopy(baseline)
        mutate(changed)
        try:
            validate(changed, inputs, inputs["trials"][1])
        except ValueError:
            pass
        else:
            raise ValueError(f"multi-stale negative control accepted: {label}")
    changed = copy.deepcopy(load(run, "b", 1))
    changed["process"] = baseline["process"]
    try:
        require(changed["process"] != baseline["process"],
                "multi-stale negative process identity reused")
    except ValueError:
        pass
    else:
        raise ValueError("multi-stale negative process identity control accepted")
    return {"provenance": provenance, "trials": trials, "controls_rejected": CONTROLS}


def validate_reference(report, inputs):
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"]
              for item in report["provenance"]["assemblies"]}
    require(len(report["provenance"]["assemblies"]) == 4
            and loaded == expected_assemblies()
            and report["provenance"]["runtime"] == "10.0.16"
            and report["provenance"]["culture"] == "en-US",
            "multi-stale negative submitted provenance differs")
    require(report["controls_rejected"] == CONTROLS,
            "multi-stale negative submitted controls differ")
    expected = [{
        "case_ids": inputs["case_ids"], "trial": trial["id"],
        "refresh_winner": trial["refresh_winner"], "prime_peer_queries": 2,
        "refresh_peer_queries": 2, "stale_before_release": True,
        "stale_address": "192.0.2.11", "stale_ttl": inputs["stale_answer_ttl"],
        "stale_ede": 3, "warm_rcode": 3, "warm_soa_ttl": inputs["refresh_ttl"],
        "warm_soa_serial": 2, "warm_peer_queries": 0,
    } for trial in inputs["trials"]]
    require(report["trials"] == expected,
            "multi-stale negative submitted trials differ")


if __name__ == "__main__":
    run = Path(sys.argv[1])
    inputs = json.loads(Path(sys.argv[2]).read_text())
    result = compare(run, inputs)
    output = run / "comparison.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(output)
