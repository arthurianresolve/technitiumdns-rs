#!/usr/bin/env python3
"""Compare current Rust Q046 resource telemetry with pinned-original observations."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import sys


class ComparisonError(ValueError):
    pass


def fail(message: str) -> None:
    raise ComparisonError(message)


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read JSON evidence {path}: {error}")
    if not isinstance(value, dict):
        fail(f"evidence root is not an object: {path}")
    return value


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fields(line: str) -> dict[str, object]:
    result: dict[str, object] = {}
    for token in line.split()[1:]:
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        if value in ("true", "false"):
            result[key] = value == "true"
        elif value.isdecimal():
            result[key] = int(value)
        else:
            result[key] = value
    return result


def sample_fields(sample: dict, prefix: str) -> dict[str, object]:
    lines = sample.get("samples")
    if not isinstance(lines, dict):
        fail("candidate sample collection is missing")
    matching = [line for line in lines.get("lines", []) if line.startswith(prefix)]
    if len(matching) != 1:
        fail(f"expected one {prefix} line, got {len(matching)}")
    return fields(matching[0])


def native_fields(sample: dict) -> dict[str, object]:
    line = sample.get("native")
    if not isinstance(line, str) or not line.startswith("native_resource_budget version=4 "):
        fail("candidate native resource schema is missing or changed")
    return fields(line)


def original_sample(trial: dict, server: str, phase: str) -> dict:
    matches = [sample for sample in trial.get("samples", [])
               if sample.get("server") == server and sample.get("phase") == phase]
    if len(matches) != 1:
        fail(f"original sample {server}/{phase} is missing or duplicated")
    return matches[0]


def stable_candidate_projection(capture: dict) -> dict:
    projected = copy.deepcopy(capture)
    projected.pop("capture_process_id", None)
    for lifecycle in ("cancel_and_rejoin", "deadline_rejoin"):
        for sample in projected[lifecycle]["samples"].values():
            resource = next(line for line in sample["lines"]
                            if line.startswith("resource_budget version="))
            sample["lines"][sample["lines"].index(resource)] = re.sub(
                r"rss_bytes=[^ ]+", "rss_bytes=<sampled>", resource)
    return projected


def validate_candidate(capture: dict, original: dict, original_comparison: dict) -> dict:
    if capture.get("schema") != "q046-candidate-resource-capture-v1" or \
            capture.get("case_id") != "S01-RESOURCE-001":
        fail("candidate capture schema or case ID changed")
    if not isinstance(capture.get("capture_process_id"), int) or \
            not isinstance(capture.get("daemon_sha256"), str):
        fail("candidate capture provenance is incomplete")
    if original.get("case_id") != "S01-RESOURCE-001" or \
            original_comparison.get("case_id") != "S01-RESOURCE-001":
        fail("original resource comparison has the wrong case ID")
    if original_comparison.get("independent_review") != "pending":
        fail("original review status changed without updating this comparison")
    if original.get("capture_sha256") != original_comparison.get("capture_sha256"):
        fail("original observations do not bind the reviewed capture digests")
    if len(original_comparison.get("negative_controls_rejected", [])) < 7:
        fail("original evidence does not reject the deadline/rejoin controls")
    if capture.get("source_commit") != original_comparison.get("source_commit"):
        fail("candidate and original capture source commits differ from the recorded pair")

    for label in ("a", "b"):
        trial = original["trials"][label]
        if trial["configured"]["effective_workers"] != 1 or \
                trial["configured"]["resolver_queue_capacity"] != 50:
            fail(f"original configured resolver limits changed in trial {label}")
        if trial["queue_pressure"]["accepted_while_held"] != 50 or \
                trial["queue_pressure"]["rejected_after_full"] is not True or \
                trial["queue_pressure"]["completed_after_release"] != 50:
            fail(f"original queue-pressure result changed in trial {label}")
        native = trial["lifecycle"]["native"]
        if native["client_request_messages_sent"] != 3 or \
                native["flight_key_after_all_disconnects"] != 1 or \
                native["extra_peer_queries_after_release"] != 1 or \
                not isinstance(native.get("surviving_udp_reply"), str) or \
                not native["surviving_udp_reply"]:
            fail(f"original all-caller-disconnected observation changed in trial {label}")
        deadline = trial["lifecycle"]["native_deadline"]
        if deadline["client_timeout_ms"] != 1200 or \
                deadline["survivor_start_delay_ms"] != 600 or \
                deadline["tcp_timeout_response_rcode"] != 2 or \
                deadline["tcp_timeout_ede_codes"] != [0] or \
                deadline["peer_queries"] != 1 or \
                deadline["extra_peer_queries_after_release"] != 0 or \
                deadline["survivor_replies"] != 1 or deadline["rejoin_replies"] != 1:
            fail(f"original 1200 ms deadline/rejoin observation changed in trial {label}")
        for server, phase in (("native", "held_after_caller_disconnect"),
                              ("native", "deadline_survivor_waiting"),
                              ("native", "deadline_after_rejoin")):
            if original_sample(trial, server, phase)["resolver_pool"]["sampled_flight_keys"] != 1:
                fail(f"original shared flight is missing at {server}/{phase} in trial {label}")

    cancel = capture.get("cancel_and_rejoin", {})
    deadline = capture.get("deadline_rejoin", {})
    if cancel.get("peer_queries") != 1 or cancel.get("post_release_peer_queries") != 0 or \
            cancel.get("survivor_rcode") != "NOERROR":
        fail("candidate cancellation/rejoin lifecycle did not complete from one peer exchange")
    if deadline.get("client_timeout_ms") != 1200 or \
            deadline.get("survivor_start_delay_ms") != 600 or \
            deadline.get("first_rcode") != "SERVFAIL" or \
            deadline.get("first_ede_codes") != [0] or \
            deadline.get("survivor_rcode") != "NOERROR" or \
            deadline.get("rejoin_rcode") != "NOERROR" or \
            deadline.get("peer_queries") != 1 or \
            deadline.get("post_release_peer_queries") != 0 or \
            deadline.get("warm_lookup_post_release_peer_queries") != 0:
        fail("candidate 1200 ms deadline/rejoin lifecycle differs from the frozen schedule")

    cancel_samples = cancel.get("samples", {})
    expected_cancel = {
        "two_callers": (2, 1, 1),
        "after_both_disconnect": (0, 1, 1),
        "after_rejoin": (1, 1, 1),
        "after_peer_release": (0, 0, 0),
        "after_shutdown": (0, 0, 0),
    }
    for phase, (waiters, flights, workers) in expected_cancel.items():
        if phase not in cancel_samples:
            fail(f"candidate cancellation sample {phase} is missing")
        sample = native_fields({"native": cancel_samples[phase]["native"]})
        if sample.get("waiters_in_use") != waiters or sample.get("flights") != flights or \
                sample.get("workers_in_use") != workers:
            fail(f"candidate cancellation ownership changed in {phase}")
        if sample.get("worker_limit") != 1 or \
                sample.get("foreground_queue_allowance") != 50 or \
                sample.get("foreground_flight_limit") != 51:
            fail(f"candidate configured worker/queue fields changed in {phase}")

    deadline_samples = deadline.get("samples", {})
    expected_deadline = {
        "two_deadline_callers": 2,
        "survivor_waiting_after_deadline": 1,
        "after_rejoin": 2,
        "after_peer_release": 0,
        "after_shutdown": 0,
    }
    for phase, waiters in expected_deadline.items():
        if phase not in deadline_samples:
            fail(f"candidate deadline sample {phase} is missing")
        sample = native_fields({"native": deadline_samples[phase]["native"]})
        if sample.get("waiters_in_use") != waiters:
            fail(f"candidate deadline waiter count changed in {phase}")
        expected_flights = 1 if waiters else 0
        if sample.get("flights") != expected_flights:
            fail(f"candidate deadline flight count changed in {phase}")
        if sample.get("worker_limit") != 1 or sample.get("foreground_queue_allowance") != 50:
            fail(f"candidate configured worker/queue fields changed in {phase}")

    return {
        "candidate": capture,
        "original": original,
        "original_comparison": original_comparison,
    }


def exercise_controls(capture: dict, original: dict, comparison: dict) -> list[str]:
    controls = []
    missing_ede = copy.deepcopy(capture)
    missing_ede["deadline_rejoin"]["first_ede_codes"] = []
    controls.append(("candidate lost original EDE 0 deadline result", missing_ede))
    repeated = copy.deepcopy(capture)
    repeated["cancel_and_rejoin"]["post_release_peer_queries"] = 1
    controls.append(("candidate added a post-release peer query", repeated))
    ended = copy.deepcopy(capture)
    ended["cancel_and_rejoin"]["samples"]["after_both_disconnect"]["native"] = \
        ended["cancel_and_rejoin"]["samples"]["after_peer_release"]["native"]
    controls.append(("candidate released the shared flight after disconnect", ended))
    missing = copy.deepcopy(capture)
    del missing["deadline_rejoin"]["samples"]["after_rejoin"]
    controls.append(("candidate omitted the rejoin sample", missing))
    rejected = []
    for label, mutated in controls:
        try:
            validate_candidate(mutated, original, comparison)
        except ComparisonError:
            rejected.append(label)
        else:
            fail(f"negative control escaped Q046 comparison: {label}")
    return rejected


def comparison_report(first: dict, second: dict, original: dict,
                      original_comparison: dict, captures: tuple[Path, Path], controls: list[str]) -> dict:
    reference = original["trials"]["a"]
    candidate = first
    original_native = reference["lifecycle"]["native"]
    original_deadline = reference["lifecycle"]["native_deadline"]
    candidate_cancel = candidate["cancel_and_rejoin"]
    candidate_deadline = candidate["deadline_rejoin"]
    candidate_native = native_fields({
        "native": candidate_cancel["samples"]["two_callers"]["native"]
    })
    original_queue = original_sample(
        reference, "native", "held_after_caller_disconnect"
    )["resolver_pool"]["sampled_queue_occupancy"]
    return {
        "schema": "q046-resource-comparison-v1",
        "case_id": "S01-RESOURCE-001",
        "verdict": "candidate fields and deadline/rejoin lifecycle compared; one scoped repeat-query deviation awaits independent review",
        "candidate_source_commit": candidate["source_commit"],
        "candidate_daemon_sha256": candidate["daemon_sha256"],
        "candidate_captures": {
            "a": {"process_id": first["capture_process_id"], "sha256": sha(captures[0])},
            "b": {"process_id": second["capture_process_id"], "sha256": sha(captures[1])},
        },
        "original_source_commit": original_comparison["source_commit"],
        "original_dns_server_commit": original_comparison["dns_server_commit"],
        "original_technitium_library_commit": original_comparison["technitium_library_commit"],
        "original_captures": original_comparison["capture_sha256"],
        "candidate_route_scope": "Rust native resolver service with a synthetic configured UDP route; the pinned original lifecycle used its built-in iterative native resolver. Ownership and client-deadline behavior are paired, while total iterative peer counts are not treated as identical workloads.",
        "field_mapping": [
            {"original": "configured.effective_workers", "original_value": reference["configured"]["effective_workers"], "candidate": "native_resource_budget.worker_limit", "candidate_value": candidate_native["worker_limit"], "result": "matched configured limit"},
            {"original": "configured.resolver_queue_capacity", "original_value": reference["configured"]["resolver_queue_capacity"], "candidate": "native_resource_budget.foreground_queue_allowance", "candidate_value": candidate_native["foreground_queue_allowance"], "result": "matched configured allowance; candidate queue saturation has a separate regression"},
            {"original": "resolver_pool.sampled_queue_occupancy", "original_value": original_queue, "candidate": "no equivalent queue-occupancy field", "candidate_value": None, "result": "not directly comparable; worker-acquisition waiters are reported separately"},
            {"original": "resolver_pool.worker_acquisition_waiters", "original_value": {"state": "unavailable", "value": None}, "candidate": "native_resource_budget.worker_acquisition_waiters", "candidate_value": candidate_native["worker_acquisition_waiters"], "result": "candidate measures a field the pinned original does not expose"},
            {"original": "resolver_pool.sampled_flight_keys", "original_value": 1, "candidate": "native_resource_budget.flights", "candidate_value": candidate_native["flights"], "result": "matched held-flight ownership"},
            {"original": "client lifetime query counter", "original_value": original_native["client_query_count_delta"], "candidate": "client_admission / resolver_counters", "candidate_value": "not the same cumulative counter", "result": "not directly comparable"},
            {"original": "cache.sampled_total_records", "original_value": "record count", "candidate": "native_resource_budget.cache_entries and cache_reserved_bytes", "candidate_value": "entry count and retained charge", "result": "different accounting units and cache ownership; no numeric parity claim"},
            {"original": "process.rss_bytes and socket_file_descriptors", "original_value": "sampled bytes and process descriptor count", "candidate": "resource_budget.rss_bytes; descriptor count unavailable", "candidate_value": "sampled RSS only", "result": "RSS has no configured budget; process descriptor totals are not reported by the candidate"},
            {"original": "encrypted_connections TLS idle/retirement entries", "original_value": "pool entries and idle state", "candidate": "managed_connections_reserved/claimed plus encrypted-pool peer tests", "candidate_value": "project-managed reservations; no per-protocol physical socket total", "result": "ownership counters and peer reuse are separate evidence"},
            {"original": "worker waiters, cache bytes/failures/expiry records and upstream socket ownership", "original_value": "unavailable or unconfigured", "candidate": "worker_acquisition_waiters and project-owned cache/connection counters; other sockets unavailable", "candidate_value": "measured where project owned", "result": "availability is explicit; unavailable is not treated as zero"},
            {"original": "client QPM for loopback capture", "original_value": "not measured; loopback bypasses QPM", "candidate": "client_admission snapshot", "candidate_value": "separate counters", "result": "not a matched admission trial"},
        ],
        "lifecycle_comparison": {
            "all_callers_disconnect_then_rejoin": {
                "original": {
                    "messages_sent": original_native["client_request_messages_sent"],
                    "peer_queries_including_native_bootstrap": original_native["peer_queries"],
                    "post_release_peer_queries": original_native["extra_peer_queries_after_release"],
                    "flight_after_disconnect": original_native["flight_key_after_all_disconnects"],
                    "rejoin_answer_wire": original_native["surviving_udp_reply"],
                },
                "candidate": {
                    "configured_route_peer_queries": candidate_cancel["peer_queries"],
                    "post_release_peer_queries": candidate_cancel["post_release_peer_queries"],
                    "flight_after_disconnect": 1,
                    "rejoin_rcode": candidate_cancel["survivor_rcode"],
                },
                "result": "candidate preserves the held flight and serves the rejoin from one exchange; original emitted one post-release native A query after its iterative bootstrap/held work",
            },
            "deadline_rejoin": {
                "original": {
                    "client_timeout_ms": original_deadline["client_timeout_ms"],
                    "survivor_start_delay_ms": original_deadline["survivor_start_delay_ms"],
                    "first_rcode": original_deadline["tcp_timeout_response_rcode"],
                    "first_ede_codes": original_deadline["tcp_timeout_ede_codes"],
                    "peer_queries": original_deadline["peer_queries"],
                    "post_release_peer_queries": original_deadline["extra_peer_queries_after_release"],
                    "survivor_replies": original_deadline["survivor_replies"],
                    "rejoin_replies": original_deadline["rejoin_replies"],
                },
                "candidate": {
                    "client_timeout_ms": candidate_deadline["client_timeout_ms"],
                    "survivor_start_delay_ms": candidate_deadline["survivor_start_delay_ms"],
                    "first_rcode": candidate_deadline["first_rcode"],
                    "first_ede_codes": candidate_deadline["first_ede_codes"],
                    "peer_queries": candidate_deadline["peer_queries"],
                    "post_release_peer_queries": candidate_deadline["post_release_peer_queries"],
                    "survivor_rcode": candidate_deadline["survivor_rcode"],
                    "rejoin_rcode": candidate_deadline["rejoin_rcode"],
                    "warm_lookup_post_release_peer_queries": candidate_deadline["warm_lookup_post_release_peer_queries"],
                },
                "result": "matched timeout, EDE 0, retained flight, survivor/rejoin answers and one peer exchange",
            },
        },
        "compatibility_decision": {
            "deviation_id": "S01-RESOURCE-NATIVE-REPEAT",
            "original_observation": "Both pinned-original trials recorded three native peer queries total, including one additional native A query after peer release; the third UDP caller still received a valid answer and the flight drained.",
            "candidate_observation": "Both current Rust captures kept one flight after both TCP callers disconnected, returned the rejoin answer from the held response, and observed zero post-release peer queries.",
            "intended_result": "Complete the rejoined lookup from the retained shared flight without issuing a redundant post-release peer A query.",
            "reason": "Avoid redundant upstream work while preserving the successful client response and normal flight/cache cleanup.",
            "scope": "The original used built-in iterative recursion and the Rust candidate used a configured synthetic UDP route. This decision covers the measured ownership/rejoin result, not total root-recursive query count.",
            "regression": "crates/tdnsd/tests/q046_resource_comparison.rs;tools/reference/compare_q046_resource_reporting.py",
            "review_status": "pending independent review",
        },
        "negative_controls_rejected": controls,
        "independent_review": "pending",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("candidate_a", type=Path)
    parser.add_argument("candidate_b", type=Path)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--original-comparison", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    first = read_json(args.candidate_a)
    second = read_json(args.candidate_b)
    original = read_json(args.original)
    original_comparison = read_json(args.original_comparison)
    for capture in (first, second):
        validate_candidate(capture, original, original_comparison)
    if first["capture_process_id"] == second["capture_process_id"]:
        fail("candidate captures reused a process")
    if first["source_commit"] != second["source_commit"] or \
            first["daemon_sha256"] != second["daemon_sha256"]:
        fail("candidate captures used different source or daemon binaries")
    if stable_candidate_projection(first) != stable_candidate_projection(second):
        fail("candidate ownership or lifecycle fields differ across fresh runs")
    controls = exercise_controls(first, original, original_comparison) if args.controls else []
    result = comparison_report(
        first, second, original, original_comparison,
        (args.candidate_a, args.candidate_b), controls)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "candidate-resource-report-a.json").write_text(
        json.dumps(first, indent=2) + "\n")
    (args.output_dir / "candidate-resource-report-b.json").write_text(
        json.dumps(second, indent=2) + "\n")
    (args.output_dir / "candidate-resource-comparison.json").write_text(
        json.dumps(result, indent=2) + "\n")
    print(json.dumps({
        "verdict": result["verdict"],
        "field_mappings": len(result["field_mapping"]),
        "candidate_captures": 2,
        "negative_controls_rejected": len(controls),
        "deviation": result["compatibility_decision"]["deviation_id"],
        "review_status": result["independent_review"],
    }))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ComparisonError as error:
        print(f"Q046 resource comparison: {error}", file=sys.stderr)
        raise SystemExit(1)
