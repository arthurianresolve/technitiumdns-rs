#!/usr/bin/env python3
"""Exercise the daemon's resolver source binding on the isolated Q031 peer."""

import copy
import json
from pathlib import Path
import queue
import socket
import subprocess
import sys
import threading

from egress_peer import DOT, LAB, PLAIN


def readiness(stdout, output):
    try:
        for line in stdout:
            if line.startswith("DNS listening on "):
                output.put(line.removeprefix("DNS listening on ").strip())
                return
    finally:
        output.put(None)


def query_packet(identifier):
    label = str(identifier).encode("ascii")
    return (
        identifier.to_bytes(2, "big")
        + b"\x01\0\0\x01" + b"\0" * 6
        + bytes([len(label)]) + label + b"\x07example\0\0\x01\0\x01"
    )


def trial(runner, record, identifier, family, peer, source, protocol):
    endpoint = f"{peer}:{PLAIN}" if family == 4 else f"[{peer}]:{PLAIN}"
    if protocol == "dot":
        bootstrap = f"{peer}:{DOT}" if family == 4 else f"[{peer}]:{DOT}"
        endpoint = f"tls://egress.example:{DOT} ({bootstrap})"
    route = {
        "networkGroupMap": {"127.0.0.1/32": "lab"},
        "forwarders": [{
            "name": "peer",
            "forwarderProtocol": {"udp": "Udp", "tcp": "Tcp", "dot": "Tls"}[protocol],
            "forwarderAddresses": [endpoint],
            "dnssecValidation": False,
        }],
        "groups": [{
            "name": "lab",
            "forwardings": [{"domains": ["*"], "forwarders": ["peer"]}],
        }],
    }
    config = record / f"route-{identifier}.json"
    config.write_text(json.dumps(route))
    args = [runner, "--admin-listen", "127.0.0.1:0", "--dns-listen", "127.0.0.1:0",
            "--forwarding-config", str(config)]
    if protocol == "dot":
        args += ["--forwarding-ca", str(record / "cert.pem")]
    if source:
        args += ["--outbound-v4" if family == 4 else "--outbound-v6", source]
    with (record / f"daemon-{identifier}.stderr").open("w") as errors:
        daemon = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=errors, text=True)
        try:
            ready = queue.Queue()
            threading.Thread(target=readiness, args=(daemon.stdout, ready), daemon=True).start()
            address = ready.get(timeout=5)
            if address is None:
                raise RuntimeError(f"daemon {identifier} exited before readiness: {daemon.poll()}")
            host, port = address.rsplit(":", 1)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind(("127.0.0.1", 0))
                client.settimeout(8)
                client.sendto(query_packet(identifier), (host, int(port)))
                response, _ = client.recvfrom(4096)
            if response[:2] != identifier.to_bytes(2, "big"):
                raise ValueError(f"response ID mismatch for {identifier}")
            rcode = response[3] & 15
            want = 2 if source and source.endswith("99") else 0
            if rcode != want:
                raise ValueError(f"query {identifier}: RCODE {rcode}, expected {want}")
            return {"query_id": identifier, "process_id": daemon.pid,
                    "family": family, "protocol": protocol,
                    "requested_source": source, "response_code": rcode}
        finally:
            daemon.terminate()
            try:
                daemon.wait(timeout=2)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=2)


def run(runner, record):
    rows = []
    for base, peer, _, selected in LAB:
        family = 4 if ":" not in peer else 6
        for offset, protocol in enumerate(("udp", "tcp", "dot"), 1):
            unavailable = "192.0.2.99" if family == 4 else "2001:db8:31::99"
            for phase, source, shift in (("default", None, 0),
                                         ("selected", selected, 10),
                                         ("unavailable", unavailable, 20),
                                         ("restored", selected, 30)):
                result = trial(runner, record, base + offset + shift, family, peer, source, protocol)
                result["phase"] = phase
                rows.append(result)
                print(json.dumps(result), flush=True)
    (record / "daemon-results.json").write_text(json.dumps(rows, indent=2) + "\n")


def validate_observations(trials, observations):
    if len(trials) != 24 or len({row["process_id"] for row in trials}) != 24:
        raise ValueError("daemon trials did not use 24 distinct processes")
    failures = [row for row in trials if row["phase"] == "unavailable"]
    if len(failures) != 6 or any(row["response_code"] != 2 for row in failures):
        raise ValueError("unavailable source trial did not produce six SERVFAIL responses")
    if any(row["response_code"] != 0 for row in trials if row["phase"] != "unavailable"):
        raise ValueError("available source trial did not produce NOERROR")
    queries = [row for row in observations if row["event"] == "query"]
    expected = {row["query_id"]: row for row in trials if row["phase"] != "unavailable"}
    if len(queries) != len(expected) or {row["query_id"] for row in queries} != expected.keys():
        raise ValueError("missing, repeated or unexpected peer query observations")
    for row in queries:
        trial = expected[row["query_id"]]
        _, peer, default, selected = LAB[0 if trial["family"] == 4 else 1]
        allowed = {trial["requested_source"]} if trial["requested_source"] else {default, selected}
        if (row["source"] not in allowed or row["protocol"] != trial["protocol"]
                or row["listener"] != peer):
            raise ValueError(f"query {row['query_id']} observed wrong source, protocol or peer")
        if row["listener_port"] != (DOT if trial["protocol"] == "dot" else PLAIN):
            raise ValueError(f"query {row['query_id']} observed wrong listener port")
    accepts = [row for row in observations if row["event"] == "accept"]
    expected_accepts = {row["connection"] for row in queries if row["protocol"] != "udp"}
    if len(accepts) != len(expected_accepts) or {row["connection"] for row in accepts} != expected_accepts:
        raise ValueError("unmatched or repeated stream accept observations")
    for row in accepts:
        matched = next(query for query in queries if query["connection"] == row["connection"])
        if (row["source"], row["protocol"]) != (matched["source"], matched["protocol"]):
            raise ValueError("stream source changed between accept and query")
    return queries, accepts


def compare(record):
    trials = json.loads((record / "daemon-results.json").read_text())
    observations = [json.loads(line) for line in (record / "peer.jsonl").read_text().splitlines()]
    queries, accepts = validate_observations(trials, observations)
    changed = copy.deepcopy(observations)
    mutated = next(row for row in changed if row["query_id"] == 1011)
    mutated["source"] = "192.0.2.10"
    try:
        validate_observations(trials, changed)
    except ValueError as error:
        negative = str(error)
    else:
        raise ValueError("source mutation was accepted")
    summary = {"case_ids": ["S03-EGRESS-001", "S03-EGRESS-002"],
               "backend": "tdnsd resolver", "trials": len(trials),
               "observed_peer_queries": len(queries), "observed_stream_accepts": len(accepts),
               "unavailable_failures": len([row for row in trials if row["phase"] == "unavailable"]),
               "negative_control": negative}
    (record / "daemon-comparison.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary))
    print(record)


if __name__ == "__main__":
    action, *args = sys.argv[1:]
    if action == "run":
        run(args[0], Path(args[1]))
    elif action == "compare":
        compare(Path(args[0]))
    else:
        raise SystemExit("expected run or compare")
