#!/usr/bin/env python3
"""Compare encrypted DNS messages independently of HTTP cache metadata."""
import hashlib
import json
from pathlib import Path
import sys


EXPECTED = {
    ("dot", "tcp", 405): "",
    ("dot", "tcp", 406): "",
    ("doh2", "GET", 407): "2.0",
    ("doh2", "POST", 408): "2.0",
    ("doh3", "GET", 409): "3.0",
    ("doh3", "POST", 410): "3.0",
    ("doq", "stream-0", 0): "doq",
    ("doq", "stream-1", 0): "doq",
}


def run(path):
    observations = {}
    identity = None
    assemblies = []
    proxy = {}
    for row in map(json.loads, path.read_text().splitlines()):
        if "assembly" in row:
            assemblies.append(row)
        elif "process" in row:
            if identity is not None or not row["quic_connection"] or not row["quic_listener"]:
                raise ValueError(f"{path.name}: inconsistent runtime metadata")
            identity = row
        elif "proxy" in row:
            identifier = row["id"]
            if identifier in proxy:
                raise ValueError(f"{path.name}: duplicate proxy exchange {identifier}")
            proxy[identifier] = row
        else:
            key = row["transport"], row["operation"], row["id"]
            if key in observations or key not in EXPECTED or row["negotiated"] != EXPECTED[key]:
                raise ValueError(f"{path.name}: duplicate or invalid exchange {key}")
            payload = bytes.fromhex(row["payload"])
            if payload[:2] != row["id"].to_bytes(2, "big") or payload[2:4] != b"\x81\x05":
                raise ValueError(f"{path.name}: response for {key} did not match its DNS ID and RCODE")
            observations[key] = row
    if identity is None or observations.keys() != EXPECTED.keys():
        raise ValueError(f"{path.name}: incomplete capture")
    if proxy.keys() != set(range(501, 509)):
        raise ValueError(f"{path.name}: incomplete proxy capture")
    return identity, assemblies, observations, proxy


def report(record):
    a_id, a_assemblies, a, proxy = run(record / "reference-a.jsonl")
    b_id, b_assemblies, b, repeated_proxy = run(record / "reference-b.jsonl")
    rust_id, _, rust, rust_proxy = run(record / "rust.jsonl")
    if len({a_id["process"], b_id["process"], rust_id["process"]}) != 3 or a_assemblies != b_assemblies:
        raise ValueError("the comparison requires two independent original processes with matching assemblies")
    if a != b or proxy != repeated_proxy:
        raise ValueError("the original captures disagree")
    results = []
    for key in EXPECTED:
        reference, candidate = a[key], rust[key]
        if reference["payload"] != candidate["payload"]:
            raise ValueError(f"DNS wire response differs for {key}")
        reference_cache = reference["cache"]
        candidate_cache = candidate["cache"]
        if reference_cache is not None or candidate_cache != ("no-store" if key[0].startswith("doh") else None):
            raise ValueError(f"unexpected cache metadata for {key}")
        results.append({
            "transport": key[0], "operation": key[1], "dns_id": key[2],
            "negotiated": candidate["negotiated"],
            "dns_sha256": hashlib.sha256(bytes.fromhex(candidate["payload"])).hexdigest(),
            "reference_cache_control": reference_cache, "rust_cache_control": candidate_cache,
        })
    proxy_results = []
    for identifier, original in proxy.items():
        candidate = rust_proxy[identifier]
        if identifier == 504:
            if original["outcome"] != "reply" or candidate["outcome"] != "v1" or candidate["window_ms"] != 300:
                raise ValueError("unexpected handling of a v1 datagram")
        elif original != candidate:
            raise ValueError(f"proxy exchange {identifier} differs")
        payload = original.get("payload")
        if payload and bytes.fromhex(payload)[:4] != identifier.to_bytes(2, "big") + b"\x81\x05":
            raise ValueError(f"proxy exchange {identifier} had the wrong DNS reply")
        proxy_results.append({
            "case": identifier, "transport": original["proxy"],
            "reference_outcome": original["outcome"], "rust_outcome": candidate["outcome"],
            "reference_dns_sha256": hashlib.sha256(bytes.fromhex(payload)).hexdigest() if payload else None,
            "observed_window_ms": candidate.get("window_ms"),
        })

    output = record / "comparison.json"
    output.write_text(json.dumps({
        "reference_runtimes": [a_id, b_id], "reference_assemblies": a_assemblies,
        "client_runtime_in_candidate_namespace": rust_id,
        "rust_binary_sha256": (record / "rust-sha256.txt").read_text().split()[0],
        "matching_exchanges": len(results), "exchanges": results,
        "proxy_exchanges": proxy_results,
    }, indent=2) + "\n")
    print(f"{len(results)} exact encrypted DNS responses and {len(proxy_results)} paired PROXY observations.")
    print(output)


if __name__ == "__main__":
    report(Path(sys.argv[1]))
