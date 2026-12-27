#!/usr/bin/env python3
"""Validate two independent pinned-original Q046 resource telemetry runs."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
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


def validate(records: list[dict]) -> dict:
    metadata = one(records, "metadata")
    if metadata.get("case_id") != "S01-RESOURCE-001":
        fail("wrong original behaviour case")
    if metadata.get("dns_server") != "9c16176002f17d88a255180d2668169411dc39e7" or \
            metadata.get("technitium_library") != "e977ca5c56e0eda080b17fcd6eb4291c108be7db":
        fail("reference source pin mismatch")
    if metadata.get("processor_count") != 1 or metadata.get("parent_netns") == metadata.get("netns"):
        fail("capture was not isolated to one CPU in a fresh network namespace")

    pool = metadata.get("configured", {})
    if pool.get("effective_workers") != 1 or pool.get("resolver_queue_capacity") != 50:
        fail("configured original resolver pool limits changed")
    if pool.get("resolver_flight_limit", {}).get("state") != "unconfigured":
        fail("original resolver flight limit was represented as configured")

    pressure = one(records, "queue_pressure", **{"case": "native_resolver_task_pool"})
    capacity = pressure.get("queue_capacity")
    if capacity != 50 or pressure.get("accepted_while_held") != capacity or \
            pressure.get("sampled_queue_occupancy") != capacity or \
            pressure.get("rejected_after_full") is not True or \
            pressure.get("completed_after_release") != capacity or \
            pressure.get("sampled_queue_after_release") != 0:
        fail("bounded original queue admission or drain did not match its observed capacity")
    if pressure.get("client_admission_measured_separately") is not True or \
            pressure.get("client_qpm_exercised") is not False:
        fail("pool admission was conflated with client QPM limiting")

    native = one(records, "lifecycle", server="native")
    explicit = one(records, "lifecycle", server="explicit_dot")
    for name, row in (("native", native), ("explicit DoT", explicit)):
        if row.get("tcp_callers_disconnected") is not True or \
                row.get("established_callers_while_held") != 2 or \
                row.get("established_callers_after_first_disconnect") != 1 or \
                row.get("established_callers_after_all_disconnects") != 0 or \
                row.get("client_request_messages_sent") != 3 or \
                not isinstance(row.get("client_query_count_delta"), int) or \
                row["client_query_count_delta"] < 1 or \
                not isinstance(row.get("extra_peer_queries_after_release"), int) or \
                row["extra_peer_queries_after_release"] < 0 or \
                row.get("flight_key_after_first_disconnect") != 1 or \
                row.get("flight_key_after_all_disconnects") != 1 or \
                row.get("flight_key_after_peer_release") != 0 or \
                not isinstance(row.get("surviving_udp_reply"), str):
            fail(f"{name} shared work did not survive both caller disconnects and settle after peer release")
    if not isinstance(native.get("peer_queries"), int) or native["peer_queries"] < 1:
        fail("native iterative peer did not observe a query")
    if native.get("peer_queries") != 3 or native.get("extra_peer_queries_after_release") != 1:
        fail("native lifecycle did not reproduce one post-release peer query in addition to the bootstrap and held query")
    if explicit.get("peer_queries") != 1 or explicit.get("extra_peer_queries_after_release") != 0:
        fail("explicit DoT lifecycle did not retain its single peer exchange")

    deadline = one(records, "deadline_lifecycle", server="native")
    if deadline.get("client_timeout_ms") != 1200 or \
            deadline.get("survivor_start_delay_ms") != 600 or \
            deadline.get("tcp_timeout_response_rcode") != 2 or \
            deadline.get("tcp_timeout_ede_codes") != [0] or \
            deadline.get("client_request_messages_sent") != 3 or \
            deadline.get("client_query_count_delta") != 3 or \
            deadline.get("resolver_flights_while_survivor_waited") != 1 or \
            deadline.get("resolver_flights_after_rejoin") != 1 or \
            deadline.get("flight_key_after_peer_release") != 0 or \
            deadline.get("peer_queries") != 1 or \
            deadline.get("extra_peer_queries_after_release") != 0 or \
            deadline.get("survivor_replies") != 1 or deadline.get("rejoin_replies") != 1:
        fail("native resolver-deadline/rejoin schedule did not preserve one shared peer exchange and both UDP replies")

    reused = one(records, "tls_reuse")
    if reused.get("reuse_verified") is not True or reused.get("accepted_connections") != 1 or \
            reused.get("accepted_queries") != 2:
        fail("sampling and the second unique request did not retain the same DoT connection")
    retirement = one(records, "tls_retirement")
    if retirement.get("last_queried_age_ms_imposed") != 960000 or \
            retirement.get("expired_entry_observed_before_maintenance") != 1 or \
            retirement.get("entries_after_maintenance") != 0 or \
            retirement.get("retirement_verified") is not True:
        fail("source-bound TLS idle expiry did not remove the aged pooled entry")

    observed = samples(records)
    expected_phases = {
        ("native", "idle"),
        ("native", "idle_after_queue_drain"),
        ("native", "held_after_first_caller_disconnect"),
        ("native", "held_after_caller_disconnect"),
        ("native", "after_peer_release"),
        ("native", "deadline_survivor_waiting"),
        ("native", "deadline_after_rejoin"),
        ("native", "after_deadline_release"),
        ("native", "after_shutdown"),
        ("explicit_dot", "idle_before_connection"),
        ("explicit_dot", "held_after_first_caller_disconnect"),
        ("explicit_dot", "held_after_caller_disconnect"),
        ("explicit_dot", "idle_after_reply"),
        ("explicit_dot", "idle_after_sampling_and_reuse"),
        ("explicit_dot", "expired_idle_before_maintenance"),
        ("explicit_dot", "after_tls_retirement"),
        ("explicit_dot", "after_shutdown"),
    }
    if set(observed) != expected_phases:
        fail(f"sample phase mismatch: missing={expected_phases - set(observed)} extra={set(observed) - expected_phases}")

    for key, sample in observed.items():
        resolver = sample.get("resolver_pool", {})
        cache = sample.get("cache", {})
        process = sample.get("process", {})
        if resolver.get("configured_workers") != 1 or resolver.get("configured_queue_allowance") != 50:
            fail(f"configured resolver pool changed in {key}")
        if resolver.get("worker_acquisition_waiters", {}).get("state") != "unavailable" or \
                resolver.get("worker_acquisition_waiters", {}).get("value") is not None:
            fail(f"unobserved worker waiters were encoded as a measured value in {key}")
        if resolver.get("flight_limit", {}).get("state") != "unconfigured":
            fail(f"unconfigured resolver flight limit changed in {key}")
        for field in ("byte_charges", "failure_entries", "expiry_records"):
            if cache.get(field, {}).get("state") != "unavailable" or cache.get(field, {}).get("value") is not None:
                fail(f"unobserved cache field {field} was encoded as a measured value in {key}")
        if process.get("rss_budget_bytes", {}).get("state") != "unconfigured" or \
                process.get("rss_budget_bytes", {}).get("value") is not None:
            fail(f"RSS was assigned an unconfigured budget in {key}")
        if process.get("upstream_socket_ownership", {}).get("state") != "unavailable" or \
                process.get("upstream_socket_ownership", {}).get("value") is not None:
            fail(f"unattributed process sockets were reported as owned upstream sockets in {key}")
        if not isinstance(process.get("rss_bytes"), int) or process["rss_bytes"] <= 0 or \
                not isinstance(process.get("socket_file_descriptors"), int):
            fail(f"process sample is missing RSS or socket descriptor observations in {key}")

    native_first_disconnect = observed[("native", "held_after_first_caller_disconnect")]
    if native_first_disconnect["resolver_pool"]["sampled_flight_keys"] != 1 or \
            native_first_disconnect["resolver_pool"]["sampled_queue_occupancy"] != 0:
        fail("native shared work did not remain owned after the first caller disconnected")
    for phase in ("deadline_survivor_waiting", "deadline_after_rejoin"):
        sample = observed[("native", phase)]
        if sample["resolver_pool"]["sampled_flight_keys"] != 1 or \
                sample["resolver_pool"]["sampled_queue_occupancy"] != 0:
            fail(f"native resolver-deadline lifecycle lost its one held flight in {phase}")
    if observed[("native", "after_deadline_release")]["resolver_pool"]["sampled_flight_keys"] != 0:
        fail("native resolver-deadline lifecycle did not release its flight")
    native_held = observed[("native", "held_after_caller_disconnect")]
    if native_held["resolver_pool"]["sampled_flight_keys"] != 1 or \
            native_held["resolver_pool"]["sampled_queue_occupancy"] != 0:
        fail("native held-worker sample did not separate one flight from zero queued tasks")
    dot_first_disconnect = observed[("explicit_dot", "held_after_first_caller_disconnect")]
    if dot_first_disconnect["resolver_pool"]["sampled_flight_keys"] != 1 or \
            dot_first_disconnect["encrypted_connections"]["tls_pool_entries"] != 1 or \
            dot_first_disconnect["encrypted_connections"]["tls_busy_entries"] != 1 or \
            dot_first_disconnect["encrypted_connections"]["tls_transactions"] != 1:
        fail("explicit DoT shared work did not remain owned after the first caller disconnected")
    dot_held = observed[("explicit_dot", "held_after_caller_disconnect")]["encrypted_connections"]
    if dot_held["tls_pool_entries"] != 1 or dot_held["tls_busy_entries"] != 1 or \
            dot_held["tls_transactions"] != 1:
        fail("DoT in-flight connection ownership was not sampled")
    dot_idle = observed[("explicit_dot", "idle_after_reply")]["encrypted_connections"]
    if dot_idle["tls_pool_entries"] != 1 or dot_idle["tls_idle_entries"] != 1 or \
            dot_idle["tls_transactions"] != 0:
        fail("idle pooled DoT connection was not sampled")
    dot_retired = observed[("explicit_dot", "after_tls_retirement")]["encrypted_connections"]
    if dot_retired["tls_pool_entries"] != 0:
        fail("expired DoT pool ownership remained after maintenance")
    dot_expired = observed[("explicit_dot", "expired_idle_before_maintenance")]["encrypted_connections"]
    if dot_expired["tls_pool_entries"] != 1 or dot_expired["tls_idle_entries"] != 1 or \
            retirement["expired_entry_observed_before_maintenance"] != 1:
        fail("aged idle DoT ownership was not sampled before the cleanup timer")

    for key in (("native", "after_peer_release"), ("native", "after_shutdown"),
                ("explicit_dot", "after_peer_release"), ("explicit_dot", "after_shutdown")):
        if key not in observed:
            continue
        if observed[key]["resolver_pool"]["sampled_flight_keys"] != 0 or \
                observed[key]["resolver_pool"]["sampled_queue_occupancy"] != 0:
            fail(f"resolver work did not settle in {key}")
    for key in (("native", "after_shutdown"), ("explicit_dot", "after_shutdown")):
        if observed[key]["resolver_pool"]["sampled_queue_occupancy"] != 0:
            fail(f"shutdown queue did not drain in {key}")

    return {"metadata": metadata, "pressure": pressure, "native": native,
            "explicit_dot": explicit, "deadline": deadline,
            "reuse": reused, "retirement": retirement,
            "samples": observed}


def exercise_controls(records: list[dict]) -> list[str]:
    controls: list[tuple[str, list[dict]]] = []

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

    missing_retry = copy.deepcopy(records)
    lifecycle = next(item for item in missing_retry if item.get("record") == "lifecycle" and
                     item.get("server") == "native")
    lifecycle["extra_peer_queries_after_release"] = 0
    controls.append(("missing native post-release peer query", missing_retry))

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
            "client_admission": row["client_admission"],
        }
    return {
        "configured": report["metadata"]["configured"],
        "pressure": report["pressure"],
        "native": report["native"],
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
            "busy and idle DoT connection reservation, reuse, and source timer retirement",
            "cache records and lifetime query counters",
            "unavailable waiter, failure-cache, cache-charge, expiry and upstream-socket values stay unavailable",
            "RSS is sampled with no configured budget",
        ],
        "process_sample_bounds": {"rss_delta_bytes_max": 64 * 1024 * 1024,
                                  "file_descriptor_delta_max": 16,
                                  "socket_descriptor_delta_max": 8},
        "observed_process_sample_deltas": sample_variation,
        "negative_controls_rejected": controls,
        "independent_review": "pending",
    }
    (args.record / "comparison.json").write_text(json.dumps(result, indent=2) + "\n")
    observations = {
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
            "client_query_counter": "Three messages were sent per lifecycle; the base native and explicit DoT runs counted one successful response, while the deadline run counted all three client queries.",
            "deadline_lifecycle": "At a 1200 ms resolver deadline, the 600 ms survivor and later rejoin shared one flight and both received answers from one peer exchange.",
            "explicit_dot_repeat_query": "Neither original trial observed an extra DoT peer query after release.",
            "independent_review": "Pending.",
            "native_repeat_query": "Each original trial observed one extra native peer A query after release in the all-callers-disconnected/rejoin lifecycle; the deadline/rejoin lifecycle observed none.",
        },
        "trials": {
            label: {
                "configured": report["metadata"]["configured"],
                "reference_runtime": report["metadata"]["runtime"],
                "queue_pressure": report["pressure"],
                "lifecycle": {
                    "native": report["native"],
                    "explicit_dot": report["explicit_dot"],
                    "native_deadline": report["deadline"],
                },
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
    print(json.dumps({"verdict": result["verdict"],
                      "assertions": len(result["deterministic_assertions"]),
                      "sample_phases": len(reports[0]["samples"]),
                      "negative_controls_rejected": len(controls),
                      "independent_review": result["independent_review"]}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except EvidenceError as error:
        print(f"original resource evidence: {error}", file=sys.stderr)
        raise SystemExit(1)
