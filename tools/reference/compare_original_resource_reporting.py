#!/usr/bin/env python3
"""Validate two independent pinned-original Q046 resource telemetry runs."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys


class EvidenceError(ValueError):
    pass


def fail(message: str) -> None:
    raise EvidenceError(message)


def read_records(path: Path) -> list[dict]:
    records: list[dict] = []
    for line_number, line in enumerate(path.read_text().splitlines(), 1):
        try:
            value = json.loads(line)
        except json.JSONDecodeError as error:
            fail(f"{path}:{line_number}: invalid JSON: {error}")
        if not isinstance(value, dict) or not isinstance(value.get("record"), str):
            fail(f"{path}:{line_number}: missing typed record")
        records.append(value)
    return records


def one(records: list[dict], record_type: str, **fields: object) -> dict:
    matches = [row for row in records if row.get("record") == record_type and
               all(row.get(key) == value for key, value in fields.items())]
    if len(matches) != 1:
        fail(f"expected exactly one {record_type} record {fields}, got {len(matches)}")
    return matches[0]


def samples(records: list[dict]) -> dict[tuple[str, str], dict]:
    result: dict[tuple[str, str], dict] = {}
    for row in records:
        if row.get("record") != "sample":
            continue
        key = (row.get("server"), row.get("phase"))
        if key in result:
            fail(f"duplicate sample {key}")
        result[key] = row
    return result


# Freeze the synthetic response independently of either implementation.
# The warm request follows a full 500 ms quiet window and a sample, so the
# remaining lifetime is just below 59.5 seconds and rounds to 59.
QUESTIONS = {
    "native": ("native", 4602),
    "explicit_udp": ("held-udp", 4606),
    "explicit_dot": ("held", 4604),
    "reuse": ("reuse", 4610),
    "survivor": ("deadline", 4621),
    "rejoin": ("deadline", 4622),
}


def reply_ttl(wire: str, scenario: str, *, warm: bool = False) -> int:
    """Check ID, flags, sections, IN A question/answer and the empty EDNS OPT."""
    label, identifier = QUESTIONS[scenario]
    name = f"{label}.resource.fixture.example.com"
    question = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split("."))
    header = struct.pack("!6H", identifier + int(warm), 0x8180, 1, 1, 0, 1)
    prefix = header + question + bytes.fromhex("0000010001c00c00010001")
    suffix = bytes.fromhex("0004c000022e00002904d0000000000000")
    ttl = 59 if warm else 60
    if wire != (prefix + struct.pack("!I", ttl) + suffix).hex():
        fail(f"unexpected {scenario} {'warm' if warm else 'cold'} DNS reply")
    return ttl


def expect(row: dict, label: str, **fields: object) -> None:
    """Missing values, booleans and integers are distinct observations."""
    for key, value in fields.items():
        if (key not in row or type(row[key]) is not type(value) or row[key] != value
                or isinstance(value, list) and any(type(x) is not type(y) for x, y in zip(row[key], value))):
            fail(f"{label}.{key}: expected {value!r}, got {row.get(key)!r}")


def validate_lifecycle(route: str, row: dict, warm: dict | None) -> None:
    iterative = route == "native"
    dot = route == "explicit_dot"
    expect(row, route, server=route, transport="dot" if dot else "udp",
           client_timeout_ms=10000 if iterative else 1200, join_observation_ms=100,
           cancel_observation_ms=1750, quiet_ms=500, tcp_callers_disconnected=True,
           established_callers_while_held=2, established_callers_after_first_disconnect=1,
           established_callers_after_all_disconnects=0, client_request_messages_sent=3,
           client_query_count_delta=1, flight_key_after_first_disconnect=1,
           flight_key_after_all_disconnects=1, flight_key_after_peer_release=0,
           bootstrap_queries=1 if iterative else 0, peer_queries_before_release=2 if iterative else 1,
           peer_queries=3 if iterative else 1, extra_peer_queries_after_release=0,
           tls_accepts=1 if dot else None, cache_records_after_reply=2 if iterative else 1)
    reply_ttl(row.get("surviving_udp_reply"), route)
    if not iterative:
        expect(warm or {}, f"{route}/warm", server=route, peer_queries=0)
        reply_ttl(warm.get("reply"), route, warm=True)


def validate(records: list[dict]) -> dict:
    metadata = one(records, "metadata")
    if metadata.get("case_id") != "S01-RESOURCE-001":
        fail("wrong original behaviour case")
    if metadata.get("dns_server") != "9c16176002f17d88a255180d2668169411dc39e7" or \
            metadata.get("technitium_library") != "e977ca5c56e0eda080b17fcd6eb4291c108be7db":
        fail("reference source pin mismatch")
    expect(metadata, "reference", processor_count=1, runtime="10.0.16")
    if not metadata.get("parent_netns") or not metadata.get("netns") or metadata["parent_netns"] == metadata["netns"]:
        fail("capture was not isolated to one CPU in a fresh network namespace")

    pool = metadata.get("configured", {})
    expect(pool, "pool", effective_workers=1, resolver_queue_capacity=50, cache_maximum_entries=32)
    expect(pool["resolver_flight_limit"], "flight limit", state="unconfigured", value=None)
    expect(pool["client_admission"], "client admission", qpm_sample_available=False)

    pressure = one(records, "queue_pressure", **{"case": "native_resolver_task_pool"})
    expect(pressure, "queue pressure", worker_held=True, queue_capacity=50, accepted_while_held=50,
           sampled_queue_occupancy=50, rejected_after_full=True, completed_after_release=50,
           sampled_queue_after_release=0, client_admission_measured_separately=True, client_qpm_exercised=False)

    routes = ("native", "explicit_udp", "explicit_dot")
    lifecycle = {route: one(records, "lifecycle", server=route) for route in routes}
    warm = {route: one(records, "warm", server=route) for route in routes[1:]}
    for route, row in lifecycle.items():
        validate_lifecycle(route, row, warm.get(route))

    deadline = one(records, "deadline_lifecycle", server="native")
    expect(deadline, "deadline", client_timeout_ms=1200, survivor_start_delay_ms=600,
           tcp_timeout_response_rcode=2, tcp_timeout_ede_codes=[0], client_request_messages_sent=3,
           client_query_count_delta=3, resolver_flights_while_survivor_waited=1,
           resolver_flights_after_rejoin=1, flight_key_after_peer_release=0, peer_queries=1,
           extra_peer_queries_after_release=0, survivor_replies=1, rejoin_replies=1)
    for key in ("survivor", "rejoin"):
        reply_ttl(deadline.get(key + "_reply"), key)
    reused = one(records, "tls_reuse")
    reply_ttl(reused.get("reply"), "reuse")
    expect(reused, "DoT reuse", second_unique_query_completed=True, reuse_verified=True,
           accepted_connections=1, accepted_queries=2)
    retirement = one(records, "tls_retirement")
    expect(retirement, "DoT retirement", last_queried_age_ms_imposed=960000,
           expired_entry_observed_before_maintenance=1, entries_after_maintenance=0, retirement_verified=True)

    observed = samples(records)
    held_phases = ("two_callers", "held_after_first_caller_disconnect",
                   "held_after_caller_disconnect", "after_rejoin")
    expected_phases = {
        *((route, phase) for route in routes for phase in held_phases),
        ("native", "idle"),
        ("native", "idle_after_queue_drain"),
        ("native", "after_peer_release"),
        ("native", "deadline_survivor_waiting"),
        ("native", "deadline_after_rejoin"),
        ("native", "after_deadline_release"),
        ("native", "after_shutdown"),
        ("explicit_udp", "idle_before_connection"),
        ("explicit_udp", "after_peer_release"),
        ("explicit_udp", "after_shutdown"),
        ("explicit_dot", "idle_before_connection"),
        ("explicit_dot", "idle_after_reply"),
        ("explicit_dot", "idle_after_sampling_and_reuse"),
        ("explicit_dot", "expired_idle_before_maintenance"),
        ("explicit_dot", "after_tls_retirement"),
        ("explicit_dot", "after_shutdown"),
    }
    if len(records) != len(expected_phases) + 10:
        fail("missing or unexpected original observation records")
    if set(observed) != expected_phases:
        fail(f"sample phase mismatch: missing={expected_phases - set(observed)} extra={set(observed) - expected_phases}")

    for (route, phase), sample in observed.items():
        key = f"{route}/{phase}"
        resolver, cache, process = sample["resolver_pool"], sample["cache"], sample["process"]
        held = phase in held_phases or phase in ("deadline_survivor_waiting", "deadline_after_rejoin")
        expect(resolver, key, configured_workers=1, configured_queue_allowance=50,
               sampled_flight_keys=int(held), sampled_queue_occupancy=0)
        expect(resolver["worker_acquisition_waiters"], key, state="unavailable", value=None)
        expect(resolver["flight_limit"], key, state="unconfigured", value=None)
        for field in ("byte_charges", "failure_entries", "expiry_records"):
            expect(cache[field], f"{key}/{field}", state="unavailable", value=None)
        expect(process["rss_budget_bytes"], key, state="unconfigured", value=None)
        expect(process["upstream_socket_ownership"], key, state="unavailable", value=None)
        for field in ("rss_bytes", "open_file_descriptors", "socket_file_descriptors"):
            if type(process.get(field)) is not int or process[field] <= 0:
                fail(f"missing process sample {key}/{field}")
        admission = sample["client_admission"]
        expect(admission["request_slots"], key, state="unavailable", value=None)
        if admission.get("qpm_sample_present") is True:
            # Each sampled client adds a /32 and shares one /24. Only the
            # native deadline case also completes a query from the TCP IP.
            count = admission.get("qpm_sample_entries")
            clients = sample["stats"]["unique_clients"]
            if type(clients) is not int or clients not in (0, 1, 2):
                fail(f"unexpected client count in {key}")
            if type(count) is not int or count not in (0, 2, 3) or count > clients + 1:
                fail(f"invalid QPM sample count in {key}")
        else:
            expect(admission, key, qpm_sample_present=False, qpm_sample_entries=None)
        busy = route == "explicit_dot" and held
        idle = route == "explicit_dot" and phase in (
            "idle_after_reply", "idle_after_sampling_and_reuse", "expired_idle_before_maintenance")
        expect(sample["encrypted_connections"], key, tls_pool_entries=int(busy or idle),
               tls_busy_entries=int(busy), tls_idle_entries=int(idle),
               tls_connected_entries=int(busy or idle), tls_transactions=int(busy))
        if route != "native":
            entries = 0 if held or phase == "idle_before_connection" else (
                2 if route == "explicit_dot" and phase != "idle_after_reply" else 1)
            expect(cache, key, sampled_total_records=entries)
    expect(observed["native", "after_peer_release"]["cache"], "iterative", sampled_total_records=2)
    expect(observed["native", "after_deadline_release"]["cache"], "deadline", sampled_total_records=3)

    return {"metadata": metadata, "pressure": pressure, **lifecycle, "warm": warm,
            "deadline": deadline,
            "reuse": reused, "retirement": retirement,
            "samples": observed}


def exercise_controls(records: list[dict]) -> list[str]:
    controls: list[tuple[str, list[dict]]] = []

    bad_qpm = copy.deepcopy(records)
    one(bad_qpm, "sample", server="native", phase="after_shutdown")["client_admission"].update(
        qpm_sample_present=True, qpm_sample_entries=4)
    controls.append(("impossible subnet sample for the loopback clients", bad_qpm))

    bad_queue = copy.deepcopy(records)
    row = next(item for item in bad_queue if item.get("record") == "queue_pressure")
    row["accepted_while_held"] -= 1
    controls.append(("changed queue admission", bad_queue))

    lost_join = copy.deepcopy(records)
    lifecycle = next(item for item in lost_join if item.get("record") == "lifecycle" and
                     item.get("server") == "native")
    lifecycle["flight_key_after_first_disconnect"] = 0
    controls.append(("shared work ended after first caller", lost_join))

    lost_rejoin = copy.deepcopy(records)
    deadline = next(item for item in lost_rejoin if item.get("record") == "deadline_lifecycle")
    deadline["rejoin_replies"] = 0
    controls.append(("deadline rejoin lost survivor response", lost_rejoin))

    missing_udp = copy.deepcopy(records)
    missing_udp.remove(next(item for item in missing_udp if item.get("record") == "lifecycle" and
                            item.get("server") == "explicit_udp"))
    controls.append(("missing explicit UDP lifecycle", missing_udp))

    late = copy.deepcopy(records)
    one(late, "lifecycle", server="native").update(
        peer_queries_before_release=1, extra_peer_queries_after_release=1)
    controls.append(("queued UDP retry attributed to the post-release window", late))

    for route in ("explicit_udp", "explicit_dot"):
        repeated = copy.deepcopy(records)
        one(repeated, "lifecycle", server=route).update(peer_queries=2, extra_peer_queries_after_release=1)
        controls.append((f"unexpected {route} repeat", repeated))
        corrupt = copy.deepcopy(records)
        one(corrupt, "warm", server=route)["reply"] = ""
        controls.append((f"missing {route} warm answer", corrupt))

    lost_tls = copy.deepcopy(records)
    one(lost_tls, "sample", server="explicit_dot", phase="after_rejoin")[
        "encrypted_connections"]["tls_transactions"] = 0
    controls.append(("lost held DoT transaction", lost_tls))

    missing = copy.deepcopy(records)
    missing.remove(next(item for item in missing if item.get("record") == "sample" and
                        item.get("server") == "native" and item.get("phase") == "idle"))
    controls.append(("missing sample phase", missing))

    duplicate = copy.deepcopy(records)
    sample = next(item for item in duplicate if item.get("record") == "sample" and
                  item.get("server") == "native" and item.get("phase") == "idle")
    duplicate.append(copy.deepcopy(sample))
    controls.append(("duplicate sample phase", duplicate))

    zero = copy.deepcopy(records)
    sample = next(item for item in zero if item.get("record") == "sample")
    sample["resolver_pool"]["worker_acquisition_waiters"] = {"value": 0, "state": "measured"}
    controls.append(("unavailable worker waiters encoded as zero", zero))

    rejected: list[str] = []
    for label, mutated in controls:
        try:
            validate(mutated)
        except EvidenceError:
            rejected.append(label)
        else:
            fail(f"negative control escaped validation: {label}")
    return rejected


def deterministic_projection(report: dict) -> dict:
    samples_projection: dict[str, dict] = {}
    for (server, phase), row in sorted(report["samples"].items()):
        samples_projection[f"{server}/{phase}"] = {
            "resolver": row["resolver_pool"],
            "cache": row["cache"],
            "stats": row["stats"],
            "tls": row["encrypted_connections"],
            # The ten-second QPM timer is independent of the caller phases.
            # Retain presence and counts in the observations after validating
            # them above. Compare all other admission fields exactly.
            "client_admission": {key: value for key, value in row["client_admission"].items()
                                 if key not in ("qpm_sample_present", "qpm_sample_entries")},
        }
    return {
        "configured": report["metadata"]["configured"],
        "pressure": report["pressure"],
        "native": report["native"],
        "explicit_udp": report["explicit_udp"],
        "warm": report["warm"],
        "explicit_dot": report["explicit_dot"],
        "deadline": report["deadline"],
        "reuse": report["reuse"],
        "retirement": report["retirement"],
        "samples": samples_projection,
    }


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("record", type=Path)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    provenance = json.loads((args.record / "provenance.json").read_text())
    if provenance["input_sha256"] != sha(args.inputs):
        fail("input fixture digest differs from recorded provenance")
    paths = [args.record / name / "reference.jsonl" for name in ("a", "b")]
    for path in paths:
        stderr = path.parent / "reference.stderr"
        if stderr.exists() and stderr.stat().st_size:
            fail(f"capture stderr is not empty: {stderr}")
    raw = [read_records(path) for path in paths]
    reports = [validate(records) for records in raw]
    projected = [deterministic_projection(report) for report in reports]
    if projected[0] != projected[1]:
        fail("the two fresh original-server captures disagree on deterministic telemetry")
    namespace_ids = [report["metadata"]["netns"] for report in reports]
    if namespace_ids[0] == namespace_ids[1]:
        fail("reference captures did not use independent network namespaces")

    sample_variation: dict[str, dict[str, int]] = {}
    for key in sorted(reports[0]["samples"]):
        first = reports[0]["samples"][key]["process"]
        second = reports[1]["samples"][key]["process"]
        rss_delta = abs(first["rss_bytes"] - second["rss_bytes"])
        fd_delta = abs(first["open_file_descriptors"] - second["open_file_descriptors"])
        socket_delta = abs(first["socket_file_descriptors"] - second["socket_file_descriptors"])
        if rss_delta > 64 * 1024 * 1024 or fd_delta > 16 or socket_delta > 8:
            fail(f"process telemetry variation exceeded the declared comparison bounds for {key}")
        sample_variation[f"{key[0]}/{key[1]}"] = {
            "rss_delta_bytes": rss_delta,
            "file_descriptor_delta": fd_delta,
            "socket_descriptor_delta": socket_delta,
        }

    controls = exercise_controls(raw[0]) if args.controls else []
    result = {
        "schema": "q046-original-comparison-v2",
        "case_id": "S01-RESOURCE-001",
        "verdict": "two fresh original captures agree within declared process-sample bounds",
        "source_commit": provenance["source_commit"],
        "dns_server_commit": provenance["dns_server_commit"],
        "technitium_library_commit": provenance["technitium_library_commit"],
        "dotnet_sdk": provenance["dotnet_sdk"],
        "input_sha256": provenance["input_sha256"],
        "runner_dll_sha256": provenance["runner_dll_sha256"],
        "capture_sha256": {path.parent.name: sha(path) for path in paths},
        "network_namespaces": namespace_ids,
        "deterministic_assertions": [
            "effective worker limit and queue allowance",
            "bounded queue admission at capacity and complete drain",
            "native and explicit DoT flight cleanup through caller disconnect and peer release",
            "explicit UDP forwarder flight cleanup through caller disconnect and peer release",
            "busy and idle DoT connection reservation, reuse, and source timer retirement",
            "iterative root bootstrap and queued A retry separated from post-release traffic",
            "correlated rejoin and warm DNS replies, cache records and lifetime query counters",
            "unavailable waiter, failure-cache, cache-charge, expiry and upstream-socket values stay unavailable",
            "RSS is sampled with no configured budget",
        ],
        "qpm_sampling": "The periodic subnet snapshot may be absent, empty or contain one /24 and one or two /32 entries. Loopback bypasses enforcement.",
        "process_sample_bounds": {"rss_delta_bytes_max": 64 * 1024 * 1024,
                                  "file_descriptor_delta_max": 16,
                                  "socket_descriptor_delta_max": 8},
        "observed_process_sample_deltas": sample_variation,
        "negative_controls_rejected": controls,
        "independent_review": "pending",
    }
    observations = {
        "schema": "q046-original-observations-v2",
        "case_id": "S01-RESOURCE-001",
        "capture_sha256": result["capture_sha256"],
        "source_commit": provenance["source_commit"],
        "source_digests": {
            "dns_server": provenance["dns_server_commit"],
            "technitium_library": provenance["technitium_library_commit"],
            "dotnet_sdk": provenance["dotnet_sdk"],
            "input_sha256": provenance["input_sha256"],
            "runner_dll_sha256": provenance["runner_dll_sha256"],
            "observer_sources": provenance["source_sha256"],
        },
        "verdict": result["verdict"],
        "process_sample_bounds": result["process_sample_bounds"],
        "observed_process_sample_deltas": sample_variation,
        "negative_controls_rejected": controls,
        "interpretation": {
            "candidate_comparison": "See the paired candidate comparison; these rows retain only pinned-original observations.",
            "client_query_counter": "Three messages were sent per lifecycle; the iterative, explicit UDP and DoT runs counted one successful response before warm lookup, while the deadline run counted all three client queries.",
            "deadline_lifecycle": "At a 1200 ms resolver deadline, the 600 ms survivor and later rejoin shared one flight and both received answers from one peer exchange.",
            "explicit_dot_repeat_query": "Neither original trial observed an extra DoT peer query after release.",
            "explicit_udp_repeat_query": "Each explicit UDP run used one exchange with zero further requests after release or on warm lookup.",
            "independent_review": "Pending.",
            "native_repeat_query": "One root NS exchange and two A requests were received before release. The second A was already queued. Both post-release windows were quiet.",
        },
        "trials": {
            label: {
                "capture_metadata": {key: value for key, value in report["metadata"].items()
                                     if key not in ("configured", "runtime")},
                "configured": report["metadata"]["configured"],
                "reference_runtime": report["metadata"]["runtime"],
                "queue_pressure": report["pressure"],
                "lifecycle": {
                    "native": report["native"],
                    "explicit_udp": report["explicit_udp"],
                    "explicit_dot": report["explicit_dot"],
                    "native_deadline": report["deadline"],
                },
                "warm": report["warm"],
                "tls_reuse": report["reuse"],
                "tls_retirement": report["retirement"],
                "samples": [
                    {key: value for key, value in sample.items() if key != "record"}
                    for _, sample in sorted(report["samples"].items())
                ],
            }
            for label, report in zip(("a", "b"), reports, strict=True)
        },
    }
    (args.record / "observations.json").write_text(json.dumps(observations, indent=2) + "\n")
    result["observations_sha256"] = sha(args.record / "observations.json")
    (args.record / "comparison.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"verdict": result["verdict"],
                      "assertions": len(result["deterministic_assertions"]),
                      "sample_phases": len(reports[0]["samples"]),
                      "negative_controls_rejected": len(controls),
                      "independent_review": result["independent_review"]}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (EvidenceError, KeyError, TypeError) as error:
        print(f"original resource evidence: {error}", file=sys.stderr)
        raise SystemExit(1)
