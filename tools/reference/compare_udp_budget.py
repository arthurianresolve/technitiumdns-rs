#!/usr/bin/env python3
"""Compare original and Rust unsigned TXT boundary datagrams after observing both."""
import copy
import hashlib
import json
from pathlib import Path
import sys


def load(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def trials(rows, key="id", count=18, start=1):
    by_id = {}
    for row in rows:
        if key not in row:
            continue
        if row[key] in by_id:
            raise ValueError(f"duplicate trial {row[key]}")
        by_id[row[key]] = row
    if set(by_id) != set(range(start, start + count)):
        raise ValueError(f"incomplete trial matrix: {sorted(by_id)}")
    return by_id


def validate(rows):
    identifier = 0
    for advertised, limit in ((None, 512), (400, 512), (512, 512), (1024, 1024), (1232, 1232), (4096, 1232)):
        for wanted in (limit - 1, limit, limit + 1):
            identifier += 1
            row = rows[identifier]
            udp = bytes.fromhex(row["udp_hex"])
            tcp = bytes.fromhex(row["tcp_hex"])
            if len(udp) > limit:
                raise ValueError(f"trial {identifier} exceeded its {limit}-byte UDP budget")
            if (
                (row["advertised"], row["limit"], row["wanted"]) != (advertised, limit, wanted)
                or row["udp_rcode"] != "NoError"
                or row["udp_tc"] != (wanted > limit)
                or row["udp_answer"] != int(wanted <= limit)
                or row["udp_opt"] != (None if advertised is None else 1232)
                or row["udp_size"] != len(udp)
                or row["tcp_size"] != len(tcp) or len(tcp) != wanted
                or row["udp_id"] != identifier or row["tcp_id"] != identifier
                or udp[:2] != identifier.to_bytes(2, "big") or tcp[:2] != identifier.to_bytes(2, "big")
            ):
                raise ValueError(f"trial {identifier} disagreed with its boundary contract")


def compare_service(original_runs, rust_run):
    service = [trials(run, "service_id", 8) for run in (*original_runs, rust_run)]
    summaries = []
    for index, kind in enumerate(("MX", "SRV", "SVCB", "HTTPS")):
        for oversized in (False, True):
            identifier = index * 2 + int(oversized) + 1
            original, repeated, rust = [matrix[identifier] for matrix in service]
            for row in (original, repeated, rust):
                if (
                    row["rr_type"] != kind or row["oversized"] != oversized
                    or row["udp_size"] > 512 or row["tcp_size"] <= 512
                    or row["udp_tc"] != oversized or row["tcp_tc"]
                    or row["udp_opt"] != 1232 or row["tcp_opt"] != 1232
                    or len(row["udp_service"]) != int(not oversized)
                    or len(row["tcp_service"]) != (40 if oversized else 1)
                    or row["udp_glue"] or len(row["tcp_glue"]) != 40
                ):
                    raise ValueError(f"service trial {identifier} disagreed with its boundary contract")
            length_fields = {"udp_size", "tcp_size"}
            semantic = lambda row: {key: value for key, value in row.items() if key not in length_fields}
            if semantic(original) != semantic(repeated) or semantic(original) != semantic(rust):
                changed = [key for key, value in semantic(original).items()
                           if repeated.get(key) != value or rust.get(key) != value]
                raise ValueError(f"service trial {identifier} differs on {changed}")
            summaries.append({
                "type": kind, "oversized": oversized,
                "reference_udp_length": original["udp_size"], "rust_udp_length": rust["udp_size"],
                "reference_tcp_length": original["tcp_size"], "rust_tcp_length": rust["tcp_size"],
                "udp_answers": len(rust["udp_service"]), "tcp_answers": len(rust["tcp_service"]),
                "udp_glue": len(rust["udp_glue"]), "tcp_glue": len(rust["tcp_glue"]),
            })
    return summaries


def compare_soa(original_runs, rust_run):
    first, second, candidate = [trials(run, "soa_id", 3, 301) for run in (*original_runs, rust_run)]
    summaries = []
    for identifier, original in first.items():
        validated = dict(original)
        original_accepted_shift = validated.pop("original_reader_accepted_shift")
        want_length = 52 if identifier == 301 else 38
        question = "longer-probe.example" if identifier == 303 else "probe.example"
        if second[identifier] != original or candidate[identifier] != validated:
            raise ValueError(f"SOA layout {identifier} has different decoded fields")
        if validated != {
            "soa_id": identifier, "input_rdlength": want_length, "question": question,
            "mname": "ns.example", "rname": "hostmaster.example",
            "serial": 127, "refresh": 3600, "retry": 600, "expire": 86400, "minimum": 900,
            "next_owner": "marker.example", "next_ipv4": "192.0.2.19", "shifted_boundary_rejected": True,
        }:
            raise ValueError(f"SOA layout {identifier} is misaligned")
        summaries.append(dict(validated, original_reader_accepted_shift=original_accepted_shift))
    return summaries


def report(record):
    first = load(record / "reference-a.jsonl")
    second = load(record / "reference-b.jsonl")
    a, b = [next(row["process"] for row in run if "process" in row) for run in (first, second)]
    if not isinstance(a, int) or not isinstance(b, int) or a == b:
        raise ValueError("two distinct reference processes are required")
    reference = trials(first)
    repeated = trials(second)
    rust_capture = load(record / "rust.jsonl")
    from compare_udp_boundaries import capture
    capture(record, first, second, rust_capture)
    rust = trials(rust_capture)
    service = compare_service((first, second), rust_capture)
    soa = compare_soa((first, second), rust_capture)
    for data in (reference, repeated, rust):
        validate(data)
    for identifier, original in reference.items():
        if repeated[identifier] != original or rust[identifier] != original:
            changed = [key for key, value in original.items()
                       if repeated[identifier].get(key) != value or rust[identifier].get(key) != value]
            raise ValueError(f"trial {identifier} differs on {changed}")
    overrun = copy.deepcopy(rust)
    overrun[3]["udp_hex"] = overrun[3]["tcp_hex"]
    try:
        validate(overrun)
    except ValueError as error:
        if str(error) != "trial 3 exceeded its 512-byte UDP budget":
            raise
        control = str(error)
    else:
        raise ValueError("one-byte UDP overrun was accepted")

    summary = {
        "cases": ["S03-UDP-001", "S03-UDP-002"],
        "scope": "SOA layout, unsigned TXT size boundaries and service-record glue",
        "reference_processes": [a, b],
        "assemblies": [row for row in first if "assembly" in row],
        "matched_trials": len(reference),
        "exact_udp_responses": len(reference),
        "exact_tcp_responses": len(reference),
        "overrun_control": control,
        "service_cases": service,
        "soa_cases": soa,
        "trials": [{
            "id": identifier,
            "limit": row["limit"],
            "udp_length": row["udp_size"],
            "udp_tc": row["udp_tc"],
            "tcp_length": row["tcp_size"],
            "udp_sha256": hashlib.sha256(bytes.fromhex(row["udp_hex"])).hexdigest(),
            "tcp_sha256": hashlib.sha256(bytes.fromhex(row["tcp_hex"])).hexdigest(),
        } for identifier, row in reference.items()],
    }
    output = record / "comparison.json"
    output.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"{len(reference)} exact TXT UDP/TCP pairs, {len(service)} matching service cases, "
          f"and {len(soa)} matching SOA layouts. Overrun control rejected.")
    print(output)


if __name__ == "__main__":
    report(Path(sys.argv[1]))
