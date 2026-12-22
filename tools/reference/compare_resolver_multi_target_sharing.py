#!/usr/bin/env python3
"""Compare pinned two-client Advanced Forwarding work and wire replies."""

import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import sys

from compare_policy_lists import require
from compare_resolver_multi_target import expected_assemblies
from compare_resolver_sharing import packet, question


CONTROLS = (
    "peer request count changed",
    "surviving client answer changed",
    "pending worker count changed",
    "loaded assembly digest changed",
    "process identity reused",
)


def load(run, capture, index):
    rows = [json.loads(line) for line in (run / f"{capture}-{index}" / "reference.jsonl").read_text().splitlines()]
    require(len(rows) == 1, "missing multi-target sharing observation")
    return rows[0]


def validate(row, inputs, trial):
    same_client = trial["scenario"] == "same-client-address"
    count = 1 if same_client else 2
    require(row["case_id"] == trial["case_id"] == inputs["case_id"] == "S05-SHARING-001"
            and row["route_case_id"] == inputs["route_case_id"] == "S05-FORWARD-002"
            and row["scenario"] == trial["scenario"]
            and row["runtime"] == "10.0.16" and row["culture"] == "en-US",
            "multi-target sharing identity differs")
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"] for item in row["assemblies"]}
    require(len(row["assemblies"]) == 4 and loaded == expected_assemblies(),
            "multi-target sharing loaded assembly digest differs")
    elapsed = [row[phase]["elapsed_ms"] for phase in ("first", "second")]
    if same_client:
        elapsed.append(row["warm"]["elapsed_ms"])
    require(all(type(value) is int and value >= 0 for value in elapsed)
            and inputs["client_timeout_ms"] - 100 <= elapsed[0] < inputs["client_timeout_ms"] + 1000
            and elapsed[1] < inputs["client_timeout_ms"]
            and (not same_client or elapsed[2] < inputs["client_timeout_ms"])
            and inputs["join_delay_ms"] - 200 <= elapsed[0] - elapsed[1] <= inputs["join_delay_ms"] + 500,
            "multi-target sharing caller deadlines differ")
    first_id = inputs["first_id"]
    clients = [client.split(":", 1)[0] for client in trial["clients"]]
    warm_index = trial["warm_client_index"]
    require(warm_index == (0 if same_client else None)
            and row["warm_client_index"] == warm_index,
            "multi-target sharing warm client differs")
    routes = [{"protocol": "Udp", "endpoint": peer, "validation": False} for peer in inputs["peers"]]
    require(row["routes"] == [
        {"client": client, "shadow": f"{client}/32", "public_ecs": False, "routes": routes}
        for client in ([clients[0], clients[1], clients[warm_index]] if same_client
                       else [clients[0], clients[1]])
    ], "multi-target sharing route or shadow marker differs")

    names = inputs.get("question_names", [inputs["name"]] * 3)
    require(len(names) == 3 and all(name.lower() == inputs["name"] for name in names),
            "sharing case variants differ in more than spelling")
    first = packet(row["first"], inputs, first_id, 2, names[0])
    second = packet(row["second"], inputs, first_id + 1, 0, names[1])
    warm = packet(row["warm"], inputs, first_id + 2, 0, names[2]) if same_client else None
    require(row["second_pending_at_first_reply"] is True
            and row["pending_workers_at_first_reply"] == count
            and row["peer_requests_before_release"] == [count, count]
            and row["peer_requests_after_release"] == ([0, 0] if same_client else None),
            "multi-target sharing peer or worker count changed")

    require(len(row["peer_queries"]) == 2, "multi-target sharing peer count differs")
    for index, observed in enumerate(row["peer_queries"]):
        require(len(observed) == count, "multi-target sharing peer request count changed")
        for variant, query in enumerate(observed):
            expected_question = question(inputs, names[variant])
            source, port = query["source"].rsplit(":", 1)
            identifier = query["query_id"]
            require(query["peer"] == inputs["peers"][index] and source == "127.0.0.1"
                    and port.isdecimal() and 0 < int(port) <= 65535
                    and type(identifier) is int and 0 <= identifier <= 65535,
                    "multi-target sharing peer attribution differs")
            expected = (struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 1)
                        + expected_question + struct.pack("!BHHIH", 0, 41, inputs["udp_limit"], 0, 0))
            require(bytes.fromhex(query["query_hex"]) == expected,
                    "multi-target sharing upstream query wire differs")
    require(len(row["peer_replies"]) == count, "multi-target sharing synthetic reply count differs")
    for variant, (reply, query) in enumerate(zip(row["peer_replies"], row["peer_queries"][1], strict=True)):
        expected_question = question(inputs, names[variant])
        answer = (b"\xc0\x0c\x00\x01\x00\x01" + struct.pack("!IH", inputs["ttl"], 4)
                  + ipaddress.IPv4Address(inputs["address"]).packed)
        expected = (struct.pack("!6H", query["query_id"], 0x8180, 1, 1, 0, 1)
                    + expected_question + answer
                    + struct.pack("!BHHIH", 0, 41, inputs["udp_limit"], 0, 0))
        require(reply["query_id"] == query["query_id"]
                and bytes.fromhex(reply["response_hex"]) == expected,
                "multi-target sharing synthetic reply wire differs")
    return {
        "case_id": inputs["case_id"], "route_case_id": inputs["route_case_id"],
        "scenario": trial["scenario"], "client_addresses": clients,
        "warm_client_index": warm_index,
        "first": first, "second": second, "warm": warm,
        "second_pending_at_first_reply": True,
        "pending_workers_at_first_reply": count,
        "peer_requests_before_release": [count, count],
        "peer_requests_after_release": [0, 0] if same_client else None,
        **({"echoed_names": names if same_client else names[:2]} if "question_names" in inputs else {}),
        "route_shadows": [f"{client}/32" for client in
                          ([clients[0], clients[1], clients[warm_index]] if same_client
                           else [clients[0], clients[1]])],
    }


def compare(run, inputs):
    used = set()
    trials = []
    provenance = None
    for index, trial in enumerate(inputs["trials"]):
        observations = [load(run, capture, index) for capture in ("a", "b")]
        normalized = []
        for row in observations:
            pid = row["process"]
            require(type(pid) is int and pid > 0 and pid not in used,
                    "multi-target sharing process identity reused")
            used.add(pid)
            current = {key: row[key] for key in ("runtime", "culture", "assemblies")}
            if provenance is None:
                provenance = current
            require(current == provenance, "multi-target sharing provenance drift")
            normalized.append(validate(row, inputs, trial))
        require(normalized[0] == normalized[1], "multi-target sharing independent captures differ")
        trials.append(normalized[0])
    require(len(used) == 2 * len(inputs["trials"]), "multi-target sharing membership differs")

    first = load(run, "a", 0)
    second = load(run, "b", 0)
    for control, mutate in (
        (CONTROLS[0], lambda row: row["peer_queries"][0].pop()),
        (CONTROLS[1], lambda row: row["second"].update(response_hex=row["first"]["response_hex"])),
        (CONTROLS[2], lambda row: row.update(pending_workers_at_first_reply=2)),
        (CONTROLS[3], lambda row: row["assemblies"][0].update(sha256="0" * 64)),
    ):
        changed = copy.deepcopy(first)
        mutate(changed)
        try:
            validate(changed, inputs, inputs["trials"][0])
        except ValueError:
            pass
        else:
            raise ValueError(f"multi-target sharing control accepted: {control}")
    changed = copy.deepcopy(second)
    changed["process"] = first["process"]
    require(changed["process"] == first["process"], "process control did not mutate")
    try:
        require(first["process"] != changed["process"], "multi-target sharing process identity reused")
    except ValueError:
        pass
    else:
        raise ValueError("multi-target sharing process identity control accepted")
    return {"provenance": provenance, "trials": trials, "controls_rejected": list(CONTROLS)}


def validate_report(report, inputs, input_bytes):
    require(report["controls_rejected"] == list(CONTROLS)
            and len(report["trials"]) == len(inputs["trials"])
            and report["input_sha256"] == hashlib.sha256(input_bytes).hexdigest(),
            "multi-target sharing submitted membership differs")
    loaded = {item["identity"].split(", ", 1)[0]: item["sha256"] for item in report["provenance"]["assemblies"]}
    require(len(loaded) == 4 and loaded == expected_assemblies()
            and report["provenance"]["runtime"] == "10.0.16"
            and report["provenance"]["culture"] == "en-US",
            "multi-target sharing submitted provenance differs")
    for observed, trial in zip(report["trials"], inputs["trials"], strict=True):
        same = trial["scenario"] == "same-client-address"
        count = 1 if same else 2
        clients = [client.split(":", 1)[0] for client in trial["clients"]]
        warm_index = trial["warm_client_index"]
        base = {"case_id": inputs["case_id"], "route_case_id": inputs["route_case_id"],
                "scenario": trial["scenario"], "client_addresses": clients,
                "warm_client_index": warm_index,
                "second_pending_at_first_reply": True,
                "pending_workers_at_first_reply": count,
                "peer_requests_before_release": [count, count],
                "peer_requests_after_release": [0, 0] if same else None,
                "route_shadows": [f"{client}/32" for client in
                                  ([clients[0], clients[1], clients[warm_index]] if same
                                   else [clients[0], clients[1]])]}
        if "question_names" in inputs:
            base["echoed_names"] = inputs["question_names"] if same else inputs["question_names"][:2]
        expected_first = {"id": inputs["first_id"], "rcode": 2, "answer": None, "ttl": None,
                          "ede": [{"code": 0, "text": "Waiting for resolver. Please try again."}]}
        expected_answer = lambda ident: {"id": ident, "rcode": 0, "answer": inputs["address"],
                                         "ttl": inputs["ttl"], "ede": []}
        require(observed == {**base, "first": expected_first,
                             "second": expected_answer(inputs["first_id"] + 1),
                             "warm": expected_answer(inputs["first_id"] + 2) if same else None},
                "multi-target sharing submitted trial differs")


if __name__ == "__main__":
    run = Path(sys.argv[1])
    input_path = Path(sys.argv[2])
    inputs = json.loads(input_path.read_text())
    report = compare(run, inputs)
    report["input_sha256"] = hashlib.sha256(input_path.read_bytes()).hexdigest()
    output = run / "comparison.json"
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(output)
