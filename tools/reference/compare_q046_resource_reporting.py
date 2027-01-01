#!/usr/bin/env python3
"""Replay the Q046 synthetic captures without starting either server."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import re
import sys

import compare_original_resource_reporting as reference
from compare_original_resource_reporting import EvidenceError, expect, fail, reply_ttl, sha


CASE = "S01-RESOURCE-001"
ROUTES = {
    "native_udp": "explicit_udp", "explicit_udp": "explicit_udp",
    "native_dot": "explicit_dot", "explicit_dot": "explicit_dot",
}
HELD = {"two_callers": 2, "after_first_disconnect": 2, "after_both_disconnect": 0, "after_rejoin": 1}
ITERATIVE_HELD = {"two_callers": 2, "after_first_disconnect": 2,
                  "after_both_disconnect": 2, "after_rejoin": 3}
DEADLINE = {"two_deadline_callers": 2, "survivor_waiting_after_deadline": 1, "after_rejoin": 2}
# Keep a single observer join interval as the upper bound on scheduling delay.
ITERATIVE_RELEASE_MS = 3_200
ITERATIVE_JOIN_MS = 100
NATIVE = "native_resource_budget"
FORWARDER = "forwarder_resource_budget"


HICKORY_RECURSOR_FIELDS = (
    "recursor_instances", "response_cache_entries", "response_cache_capacity",
    "validated_response_cache_entries", "validated_response_cache_capacity",
    "name_server_cache_entries", "name_server_cache_capacity",
    "connection_cache_entries", "connection_cache_capacity",
)
HICKORY_VALIDATION_FIELDS = (
    "validation_cache_entries", "validation_cache_capacity", "mtl_ladder_cache_entries",
    "mtl_ladder_cache_bytes", "mtl_ladder_cache_entry_capacity", "mtl_ladder_cache_byte_capacity",
)
HICKORY_ORDINARY_FIELDS = (
    "ordinary_response_cache_entries", "ordinary_response_cache_capacity",
    *("ordinary_" + field for field in HICKORY_VALIDATION_FIELDS),
)
HICKORY_FIELDS = (
    *HICKORY_RECURSOR_FIELDS, *HICKORY_VALIDATION_FIELDS,
    "ordinary_resolver_instances", *HICKORY_ORDINARY_FIELDS,
)


def unique_fields(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            fail(f"duplicate field {key}")
        result[key] = value
    return result


def read_json(path: Path) -> dict:
    value = json.loads(path.read_bytes(), object_pairs_hook=unique_fields)
    if not isinstance(value, dict):
        fail(f"expected a JSON object in {path}")
    return value


def digest(value: str, length: int = 64) -> str:
    if not isinstance(value, str) or not re.fullmatch(f"[0-9a-f]{{{length}}}", value):
        fail(f"invalid {length}-character digest")
    return value


def paired_candidate_source_commit(first: dict, second: dict) -> str:
    """Require both candidate trials to name one independently pinned revision."""
    revisions = [digest(capture.get("source_commit"), 40) for capture in (first, second)]
    if revisions[0] != revisions[1]:
        fail("candidate captures use different source commits")
    return revisions[0]


def paired_candidate_namespaces(first: dict, second: dict) -> list[str]:
    """Require distinct Linux namespace identities for the isolated iterative trials."""
    namespaces = [capture.get("network_namespace") for capture in (first, second)]
    if any(not isinstance(namespace, str) or re.fullmatch(r"net:\[[1-9][0-9]*\]", namespace) is None
           for namespace in namespaces):
        fail("isolated candidate network namespace is missing or malformed")
    if namespaces[0] == namespaces[1]:
        fail("iterative candidate captures reused a network namespace")
    return namespaces


def original_records(trial: dict) -> list[dict]:
    """Restore record boundaries from the published original-only observations."""
    return [
        dict(trial["capture_metadata"], configured=trial["configured"], runtime=trial["reference_runtime"]),
        trial["queue_pressure"], *trial["lifecycle"].values(), *trial["warm"].values(),
        trial["tls_reuse"], trial["tls_retirement"],
        *(dict(row, record="sample") for row in trial["samples"]),
    ]


def validate_original(original: dict, comparison: dict, observation_sha: str) -> None:
    expect(original, "original", schema="q046-original-observations-v2", case_id=CASE)
    source = original["source_digests"]
    expect(comparison, "original comparison", schema="q046-original-comparison-v2", case_id=CASE,
           observations_sha256=observation_sha, capture_sha256=original["capture_sha256"],
           source_commit=digest(original["source_commit"], 40), independent_review="pending",
           dns_server_commit=source["dns_server"], technitium_library_commit=source["technitium_library"],
           dotnet_sdk="10.0.405", runner_dll_sha256=digest(source["runner_dll_sha256"]),
           input_sha256=digest(source["input_sha256"]))
    fixture = "evidence/material-improvements/original-resource-input.json"
    expect(source, "observer", dotnet_sdk=comparison["dotnet_sdk"],
           input_sha256=source["observer_sources"][fixture])
    if set(original["trials"]) != {"a", "b"} or set(original["capture_sha256"]) != {"a", "b"}:
        fail("expected two original trials")
    if len({digest(h) for h in original["capture_sha256"].values()}) != 2:
        fail("original capture digests are identical")
    namespaces, projections = [], []
    for label in ("a", "b"):
        trial = original["trials"][label]
        records = original_records(trial)
        report = reference.validate(records)
        metadata = report["metadata"]
        expect(metadata, label, dns_server=source["dns_server"], technitium_library=source["technitium_library"])
        namespaces.append(metadata["netns"])
        projections.append(reference.deterministic_projection(report))
        if set(trial["lifecycle"]) != {"native", "explicit_udp", "explicit_dot", "native_deadline"} or (
                set(trial["warm"]) != {"explicit_udp", "explicit_dot"}):
            fail(f"unexpected original routes for {label}")
        for route, row in trial["lifecycle"].items():
            expect(row, route, server="native" if route == "native_deadline" else route)
        for route, row in trial["warm"].items():
            expect(row, route, server=route)
    if namespaces[0] == namespaces[1] or projections[0] != projections[1]:
        fail("original trials lack independent, repeatable observations")
    controls = reference.exercise_controls(original_records(original["trials"]["a"]))
    expect(original, "original", negative_controls_rejected=controls)
    expect(comparison, "original comparison", network_namespaces=namespaces, negative_controls_rejected=controls)


def parse_report(lines: list[str]) -> dict:
    """Reject duplicate lines or tokens before selecting the active resolver."""
    if not isinstance(lines, list):
        fail("expected a list of report lines")
    reports = {}
    for line in lines:
        if not isinstance(line, str) or not line.strip():
            fail("empty or invalid report line")
        name, *tokens = line.split()
        if name in reports:
            fail(f"duplicate {name} report")
        fields = {}
        for token in tokens:
            key, _, value = token.partition("=")
            if not key or not value or key in fields:
                fail(f"malformed or duplicate {name} field {token}")
            if value in ("true", "false"):
                fields[key] = value == "true"
            elif value.isdecimal():
                fields[key] = int(value)
            else:
                fields[key] = value
        reports[name] = fields
    return reports


def validate_sample(route: str, phase: str, lines: list[str], waiters: int, held: bool,
                    require_sockets: bool = False, require_hickory: bool = False,
                    extended_hickory: bool = False,
                    explicit_socket_ownership: bool = False) -> dict:
    """Check ownership without treating an unavailable descriptor sample as a measurement."""
    label = f"{route}/{phase}"
    shutdown = phase == "after_shutdown"
    native = not route.startswith("explicit_")
    dot = route.endswith("_dot")
    active, inactive = (NATIVE, FORWARDER) if native else (FORWARDER, NATIVE)
    reports = parse_report(lines)
    resources = {"resource=connection", "resource=stream", "resource=resolver_waiter"}
    expected_reports = resources | {
        active,
        inactive,
        "resource_budget",
        "resource_unmeasured",
        "process_descriptors",
        "client_admission",
    }
    if require_sockets or "native_socket_ownership" in reports:
        expected_reports.add("native_socket_ownership")
    if explicit_socket_ownership and route.startswith("explicit_"):
        expected_reports.add("explicit_peer_socket_ownership")
    if require_hickory:
        expected_reports.add("hickory_cache_ownership")
    if set(reports) != expected_reports:
        fail(f"missing or unexpected reports at {label}")
    if "native_socket_ownership" in reports:
        sockets = reports["native_socket_ownership"]
        if native:
            udp = int(held and route in ("native_udp", "iterative", "deadline_rejoin"))
            expect(sockets, label, version=1, sampling="best_effort", scope="native_non_pool_udp_tcp",
                   udp_sockets=udp, tcp_streams=0, tcp_connecting=0, quiescent=not bool(udp),
                   other_transports="unavailable")
        elif set(sockets) != {"unavailable"} or sockets["unavailable"] is not True:
            fail(f"inactive native sockets are not unavailable at {label}")
    if explicit_socket_ownership and route.startswith("explicit_"):
        sockets = reports["explicit_peer_socket_ownership"]
        udp = int(route == "explicit_udp" and held)
        expect(sockets, label, version=1, sampling="best_effort", udp_sockets=udp,
               tcp_streams=0, tcp_connecting=0, quiescent=not bool(udp))
    if require_hickory:
        hickory = reports["hickory_cache_ownership"]
        fields = HICKORY_FIELDS if extended_hickory else HICKORY_RECURSOR_FIELDS
        if set(hickory) != {"version", "sampling", *fields}:
            fail(f"Hickory cache record fields differ at {label}")
        iterative = route == "iterative" and phase != "after_shutdown"
        expect(hickory, label, version=2 if extended_hickory else 1, sampling="best_effort",
               recursor_instances=int(iterative), response_cache_entries=0,
               response_cache_capacity=0, validated_response_cache_entries=0,
               validated_response_cache_capacity=0,
               name_server_cache_capacity=64 if iterative else 0,
               connection_cache_capacity=64 if iterative else 0)
        for field in ("name_server_cache_entries", "connection_cache_entries"):
            count = hickory[field]
            if count == "unavailable" and (not extended_hickory or (iterative and held)):
                continue
            if type(count) is not int or not 0 <= count <= (64 if iterative else 0):
                fail(f"invalid Hickory {field} at {label}")
        if extended_hickory:
            # This synthetic schedule has DNSSEC and ECS disabled. No validator
            # or prefix registry can be busy. Plain UDP also owns an EDNS fallback.
            ordinary = 0 if shutdown else {
                "native_udp": 2, "deadline_rejoin": 2, "native_dot": 1,
            }.get(route, 0)
            expect(hickory, label, ordinary_resolver_instances=ordinary)
            for field in (*HICKORY_VALIDATION_FIELDS, *HICKORY_ORDINARY_FIELDS):
                expect(hickory, label, **{field: 0})
    general = reports["resource_budget"]
    expect(general, label, version=3, phase="shutdown" if shutdown else "running",
           listener_ingress_ownership="unavailable", rss_budget="unconfigured")
    if type(general.get("rss_bytes")) is not int or general["rss_bytes"] <= 0:
        fail(f"missing RSS in {label}")
    unmeasured = reports["resource_unmeasured"]
    if extended_hickory:
        expect(unmeasured, label, version=4, process_rss_budget="unconfigured",
               file_descriptor_budget="unconfigured", socket_buffer_budget="unconfigured",
               encrypted_pool_residency="unavailable",
               dnscrypt_session_residency="unavailable",
               non_quic_connection_retirement="unavailable")
    else:
        expect(unmeasured, label, version=2, process_rss_budget="unconfigured",
               file_descriptor_budget="unconfigured", socket_buffer_budget="unconfigured",
               encrypted_pool_residency="unavailable", hickory_validation_cache="unavailable",
               non_quic_connection_retirement="unavailable")
    descriptors = reports["process_descriptors"]
    expect(descriptors, label, version=1, sampling="best_effort", ownership="process_total")
    open_fds = descriptors.get("open_fds")
    socket_fds = descriptors.get("socket_fds")
    if open_fds == socket_fds == "unavailable":
        expect(descriptors, label, sampler_fd_included="unavailable")
    elif (type(open_fds) is int and open_fds >= 1 and type(socket_fds) is int
          and 0 <= socket_fds <= open_fds):
        expect(descriptors, label, sampler_fd_included=1)
    else:
        fail(f"invalid process descriptor sample at {label}")
    expect(reports["client_admission"], label, version=1, registered_clients=0)
    for resource in resources:
        expect(reports[resource], label, active=0, admitted=0, rejected_global=0, rejected_client=0)
    if set(reports[inactive]) != {"unavailable"} or reports[inactive]["unavailable"] is not True:
        fail(f"inactive resolver is not unavailable at {label}")
    row = reports[active]
    owned = int(dot and not shutdown)
    entries = 0 if held else 1 + int(dot and phase in ("after_reuse", "after_shutdown"))
    expect(row, label, sampling="best_effort", socket_scope="project_managed",
           quiescent=not (held or owned), waiter_limit=16, waiters_in_use=waiters,
           cache_entry_limit=4, cache_entries=entries, failure_entries=0, failure_expiry_records=0,
           other_upstream_connections="unavailable", managed_connections_reserved=owned,
           managed_connections_claimed=owned, managed_connection_waiters=0,
           managed_upstreams_registered=int(dot), managed_upstream_connection_limit=int(dot),
           managed_upstream_connections_reserved=owned, managed_upstream_connections_claimed=owned,
           managed_upstream_waiters=0, managed_quic_retiring_reservations=0,
           managed_upstream_quic_retiring_reservations=0)
    if native:
        native_version = row.get("version")
        accepted_versions = (6, 7) if extended_hickory else (4,)
        if native_version not in accepted_versions:
            fail(f"unsupported native resource report version at {label}")
        expect(row, label,
               worker_limit=1, workers_in_use=int(held), flights=int(held),
               foreground_queue_allowance=50, foreground_flight_limit=51, worker_acquisition_waiters=0,
               background_in_use=0, prefetch_in_use=0, refresh_in_use=0, cache_byte_limit=8192,
               validation_reuse_entries=0, validation_reuse_reserved_bytes=0)
        if native_version == 7:
            failure_charge = row.get("failure_reserved_bytes")
            failure_limit = row.get("failure_byte_limit")
            failure_evictions = row.get("failure_fifo_evictions")
            if (type(failure_limit) is not int or failure_limit != min(row["cache_byte_limit"], 1024 * 1024)
                    or type(failure_charge) is not int or not 0 <= failure_charge <= failure_limit
                    or bool(failure_charge) != bool(row["failure_entries"])
                    or row["failure_expiry_records"] != row["failure_entries"]
                    or type(failure_evictions) is not int or failure_evictions != 0):
                fail(f"invalid native failure-cache accounting at {label}")
    else:
        expect(row, label, version=3, active_limit=1, active_in_use=int(held), queue_limit=50,
               queued_in_use=0, single_flights=int(held), multi_flights=0, failure_reserved_bytes=0,
               cache_byte_limit=16777216)
    charge = row.get("cache_reserved_bytes")
    if type(charge) is not int or not 0 <= charge <= row["cache_byte_limit"] or bool(charge) != bool(entries):
        fail(f"cache ownership disagrees with entry count at {label}")
    return row


def validate_samples(route: str, samples: dict, require_sockets: bool = False,
                     require_hickory: bool = False,
                     extended_hickory: bool = False,
                     explicit_socket_ownership: bool = False) -> dict:
    held = (DEADLINE if route == "deadline_rejoin" else
            ITERATIVE_HELD if route == "iterative" else HELD)
    drained = {"after_peer_release", "after_shutdown"}
    if route != "deadline_rejoin":
        drained.add("after_warm")
    if route.endswith("_dot"):
        drained.add("after_reuse")
    if set(samples) != set(held) | drained:
        fail(f"missing or unexpected {route} checkpoints")
    return {phase: validate_sample(route, phase, lines, held.get(phase, 0), phase in held,
                                   require_sockets, require_hickory, extended_hickory,
                                   explicit_socket_ownership)
            for phase, lines in samples.items()}


def validate_iterative_deadline(candidate: dict, original: dict, *, bounded_release: bool = False) -> None:
    """Require both candidate deadlines to match the pinned window."""
    original_ms = original.get("client_timeout_ms")
    candidate_ms = candidate.get("client_timeout_ms")
    listener_ms = candidate.get("dns_request_timeout_ms")
    release_after_ms = candidate.get("release_after_ms")
    if original_ms != 10_000 or candidate_ms != original_ms or listener_ms != original_ms:
        fail("iterative resolver and listener deadlines do not match the pinned 10,000 ms original")
    if type(release_after_ms) is not int or release_after_ms < ITERATIVE_RELEASE_MS:
        fail("iterative release missed the 3,200 ms minimum beyond the former 2,900 ms deadline")
    if bounded_release:
        expect(candidate, "iterative", join_observation_ms=ITERATIVE_JOIN_MS)
        if release_after_ms >= ITERATIVE_RELEASE_MS + ITERATIVE_JOIN_MS:
            fail("iterative release was delayed by at least one 100 ms join interval")


def validate_candidate(capture: dict, original: dict) -> dict:
    budgets = {}
    schema = capture.get("schema")
    require_sockets = schema in ("q046-candidate-resource-capture-v4",
                                 "q046-candidate-resource-capture-v5",
                                 "q046-candidate-resource-capture-v6",
                                 "q046-candidate-resource-capture-v7")
    require_hickory = schema in ("q046-candidate-resource-capture-v5",
                                 "q046-candidate-resource-capture-v6",
                                 "q046-candidate-resource-capture-v7")
    extended_hickory = schema in ("q046-candidate-resource-capture-v6",
                                  "q046-candidate-resource-capture-v7")
    explicit_socket_ownership = schema == "q046-candidate-resource-capture-v7"
    for route, counterpart in ROUTES.items():
        row = capture[route]
        peer = original["lifecycle"][counterpart]
        expect(row, route, **{key: peer[key] for key in (
            "transport", "client_timeout_ms", "join_observation_ms", "cancel_observation_ms",
            "quiet_ms", "client_request_messages_sent", "peer_queries", "surviving_udp_reply")},
            post_release_peer_queries=peer["extra_peer_queries_after_release"])
        reply_ttl(row["surviving_udp_reply"], counterpart)
        expect(row["warm"], route, peer_queries=original["warm"][counterpart]["peer_queries"],
               reply=original["warm"][counterpart]["reply"])
        reply_ttl(row["warm"]["reply"], counterpart, warm=True)
        if route.endswith("_dot"):
            reuse = original["tls_reuse"]
            expect(row["tls_reuse"], route, accepted_connections=reuse["accepted_connections"],
                   accepted_queries=reuse["accepted_queries"], reply=reuse["reply"])
        elif "tls_reuse" in row:
            fail(f"unexpected TLS evidence for {route}")
        budgets[route] = validate_samples(route, row["samples"], require_sockets,
                                          require_hickory, extended_hickory,
                                          explicit_socket_ownership)

    if schema in ("q046-candidate-resource-capture-v3", "q046-candidate-resource-capture-v4",
                  "q046-candidate-resource-capture-v5", "q046-candidate-resource-capture-v6",
                  "q046-candidate-resource-capture-v7"):
        iterative = capture.get("iterative")
        if not isinstance(iterative, dict):
            fail("iterative lifecycle report is missing")
        original_iterative = original["lifecycle"]["native"]
        bootstrap_queries = iterative.get("bootstrap_queries")
        bootstrap_qnames = iterative.get("bootstrap_query_names")
        expected_bootstrap = [
            "com.", "example.com.", "fixture.example.com.",
            "resource.fixture.example.com.", "native.resource.fixture.example.com.",
        ]
        if (type(bootstrap_queries) is not int or bootstrap_queries != len(expected_bootstrap)
                or not isinstance(bootstrap_qnames, list)
                or bootstrap_qnames != expected_bootstrap):
            fail("iterative root bootstrap sequence is missing or out of order")
        peer_queries = iterative.get("peer_queries_before_release")
        if type(peer_queries) is not int or peer_queries != bootstrap_queries + 1:
            fail("iterative peer request count omits bootstrap or held terminal work")
        validate_iterative_deadline(iterative, original_iterative, bounded_release=extended_hickory)
        expect(iterative, "iterative", client_timeout_ms=original_iterative["client_timeout_ms"],
               join_observation_ms=original_iterative["join_observation_ms"],
               cancel_observation_ms=original_iterative["cancel_observation_ms"],
               quiet_ms=original_iterative["quiet_ms"], client_request_messages_sent=3,
               peer_queries_before_release=peer_queries,
               peer_queries=peer_queries, post_release_peer_queries=0,
               warm_peer_queries=0, surviving_udp_reply=original_iterative["surviving_udp_reply"])
        reply_ttl(iterative["surviving_udp_reply"], "native")
        reply_ttl(iterative["warm_reply"], "native", warm=True)
        budgets["iterative"] = validate_samples("iterative", iterative["samples"], require_sockets,
                                                  require_hickory, extended_hickory,
                                                  explicit_socket_ownership)
    elif capture.get("schema") != "q046-candidate-resource-capture-v2":
        fail("unsupported candidate resource capture schema")

    deadline = capture["deadline_rejoin"]
    peer = original["lifecycle"]["native_deadline"]
    expect(deadline, "deadline", client_timeout_ms=peer["client_timeout_ms"],
           survivor_start_delay_ms=peer["survivor_start_delay_ms"], first_rcode="SERVFAIL",
           first_ede_codes=peer["tcp_timeout_ede_codes"], peer_queries=peer["peer_queries"],
           post_release_peer_queries=peer["extra_peer_queries_after_release"],
           survivor_reply=peer["survivor_reply"], rejoin_reply=peer["rejoin_reply"],
           survivor_rcode="NOERROR", rejoin_rcode="NOERROR", warm_lookup_post_release_peer_queries=0)
    reply_ttl(deadline["warm_reply"], "rejoin", warm=True)
    budgets["deadline_rejoin"] = validate_samples("deadline_rejoin", deadline["samples"], require_sockets,
                                                    require_hickory, extended_hickory,
                                                    explicit_socket_ownership)
    return budgets


def stable_projection(capture: dict) -> dict:
    """Compare build, lifecycle and ownership after checking each trial's sampled values."""
    projected = copy.deepcopy(capture)
    del projected["capture_process_id"]
    projected.pop("network_namespace", None)
    if projected["schema"] in ("q046-candidate-resource-capture-v6",
                                "q046-candidate-resource-capture-v7"):
        # validate_candidate independently bounds both clocks before this comparison.
        # Preserve the measured durations in each raw report and the paired summary.
        del projected["iterative"]["release_after_ms"]
    routes = (*ROUTES, *(("iterative",) if "iterative" in projected else ()), "deadline_rejoin")
    for route in routes:
        for lines in projected[route]["samples"].values():
            for i, line in enumerate(lines):
                if line.startswith("resource_budget "):
                    lines[i] = re.sub(r"\brss_bytes=\d+\b", "rss_bytes=<sampled>", line)
                elif line.startswith("process_descriptors "):
                    lines[i] = re.sub(r"\bopen_fds=(?:\d+|unavailable)\b", "open_fds=<sampled>", line)
                    lines[i] = re.sub(r"\bsocket_fds=(?:\d+|unavailable)\b", "socket_fds=<sampled>", lines[i])
    return projected


def exercise_controls(capture: dict, original: dict) -> list[str]:
    rejected = []

    def reject(label: str, mutation) -> None:
        changed = copy.deepcopy(capture)
        mutation(changed)
        try:
            validate_candidate(changed, original)
        except EvidenceError:
            rejected.append(label)
        else:
            fail(f"negative control escaped Q046 comparison: {label}")

    def replace(route, phase, before, after):
        def mutate(data):
            lines = data[route]["samples"][phase]
            lines[:] = [line.replace(before, after) for line in lines]
        return mutate

    def remove_descriptor_sample(data):
        lines = data["native_udp"]["samples"]["after_shutdown"]
        lines[:] = [line for line in lines if not line.startswith("process_descriptors ")]

    def descriptor_fields(**updates):
        def mutate(data):
            lines = data["native_udp"]["samples"]["after_shutdown"]
            index = next(i for i, line in enumerate(lines) if line.startswith("process_descriptors "))
            fields = lines[index].split()
            for position, field in enumerate(fields):
                key = field.partition("=")[0]
                if key in updates:
                    fields[position] = f"{key}={updates[key]}"
            lines[index] = " ".join(fields)
        return mutate

    for route in ROUTES:
        reject(f"{route} post-release repeat", lambda c: c[route].update(post_release_peer_queries=1))
        reject(f"{route} missing rejoin", lambda c: c[route]["samples"].pop("after_rejoin"))
        reject(f"{route} warm peer work", lambda c: c[route]["warm"].update(peer_queries=1))
    if "iterative" in capture:
        reject("iterative root bootstrap missing", lambda c: c["iterative"].update(bootstrap_queries=0))
        reject("iterative peer work after release", lambda c: c["iterative"].update(post_release_peer_queries=1))
        reject("iterative peer work on warm hit", lambda c: c["iterative"].update(warm_peer_queries=1))
        reject("iterative held flight lost", replace("iterative", "after_both_disconnect",
                                                       "flights=1", "flights=0"))
    reject("wrong transport", lambda c: c["native_dot"].update(transport="udp"))
    reject("lost rejoin answer", lambda c: c["explicit_udp"].update(surviving_udp_reply=""))
    reject("missing deadline EDE", lambda c: c["deadline_rejoin"].update(first_ede_codes=[]))
    reject("wrong deadline survivor ID", lambda c: c["deadline_rejoin"].update(
        survivor_reply=c["deadline_rejoin"]["rejoin_reply"]))
    reject("warm TTL still 60", lambda c: c["native_udp"]["warm"].update(
        reply=c["native_udp"]["warm"]["reply"].replace("0000003b0004", "0000003c0004")))
    reject("lost shared flight", replace("native_udp", "after_both_disconnect", "flights=1", "flights=0"))
    reject("premature waiter release", replace("explicit_dot", "after_first_disconnect",
                                              "waiters_in_use=2", "waiters_in_use=1"))
    reject("released idle TLS claim", replace("native_dot", "after_warm",
                                             "managed_connections_claimed=1", "managed_connections_claimed=0"))
    reject("reconnected TLS peer", lambda c: c["explicit_dot"]["tls_reuse"].update(accepted_connections=2))
    reject("upstream reservation at shutdown", replace("explicit_dot", "after_shutdown",
        "managed_upstream_connections_reserved=0", "managed_upstream_connections_reserved=1"))
    reject("duplicate report", lambda c: c["native_udp"]["samples"]["after_rejoin"].append(
        c["native_udp"]["samples"]["after_rejoin"][0]))
    reject("duplicate counter", replace("explicit_udp", "two_callers", "queued_in_use=0",
                                        "queued_in_use=1 queued_in_use=0"))
    reject("unavailable represented as zero", replace("native_dot", "after_shutdown",
        "other_upstream_connections=unavailable", "other_upstream_connections=0"))
    reject("missing process descriptor sample", remove_descriptor_sample)
    reject("inconsistent process descriptor counts", descriptor_fields(open_fds=0, socket_fds=1))
    reject("unavailable descriptor sample claims sampler inclusion", descriptor_fields(
        open_fds="unavailable", socket_fds="unavailable", sampler_fd_included=1))
    reject("measured descriptor sample loses sampler inclusion", descriptor_fields(
        open_fds=3, socket_fds=1, sampler_fd_included="unavailable"))
    reject("boolean descriptor sampler inclusion", descriptor_fields(
        open_fds=3, socket_fds=1, sampler_fd_included="true"))
    if capture.get("schema") in ("q046-candidate-resource-capture-v4",
                                  "q046-candidate-resource-capture-v5",
                                  "q046-candidate-resource-capture-v6",
                                  "q046-candidate-resource-capture-v7"):
        def remove_native_socket_sample(data):
            lines = data["native_udp"]["samples"]["two_callers"]
            lines[:] = [line for line in lines if not line.startswith("native_socket_ownership ")]

        reject("missing native socket ownership", remove_native_socket_sample)
        reject("held native UDP socket omitted", replace("native_udp", "two_callers", "udp_sockets=1", "udp_sockets=0"))
        reject("native UDP socket retained after release", replace("native_udp", "after_peer_release", "udp_sockets=0", "udp_sockets=1"))
        reject("managed TLS double counted as native TCP", replace("native_dot", "after_warm", "tcp_streams=0", "tcp_streams=1"))
        reject("native connect retained at shutdown", replace("native_udp", "after_shutdown", "tcp_connecting=0", "tcp_connecting=1"))
        reject("native socket scope mislabelled", replace("native_udp", "two_callers", "scope=native_non_pool_udp_tcp", "scope=process_total"))
        reject("unmeasured native transports replaced by zero", replace("native_udp", "two_callers", "other_transports=unavailable", "other_transports=0"))
        reject("inactive native sockets replaced by zero", replace("explicit_udp", "two_callers", "native_socket_ownership unavailable=true", "native_socket_ownership udp_sockets=0"))
        reject("numeric inactive native marker", replace("explicit_udp", "two_callers", "native_socket_ownership unavailable=true", "native_socket_ownership unavailable=1"))
    if capture.get("schema") == "q046-candidate-resource-capture-v7":
        def mutate_explicit_socket(route, phase, key, value):
            def mutate(data):
                lines = data[route]["samples"][phase]
                index = next(i for i, line in enumerate(lines)
                             if line.startswith("explicit_peer_socket_ownership "))
                fields = lines[index].split()
                fields[:] = [f"{key}={value}" if field.startswith(f"{key}=") else field
                             for field in fields]
                lines[index] = " ".join(fields)
            return mutate

        def remove_explicit_socket_sample(data):
            lines = data["explicit_udp"]["samples"]["two_callers"]
            lines[:] = [line for line in lines
                        if not line.startswith("explicit_peer_socket_ownership ")]

        reject("missing explicit-peer socket ownership", remove_explicit_socket_sample)
        reject("held explicit UDP owner omitted", mutate_explicit_socket(
            "explicit_udp", "two_callers", "udp_sockets", 0))
        reject("explicit UDP owner retained after release", mutate_explicit_socket(
            "explicit_udp", "after_peer_release", "udp_sockets", 1))
        reject("managed DoT double counted as explicit TCP", mutate_explicit_socket(
            "explicit_dot", "after_warm", "tcp_streams", 1))
    if native_failure_field_mapping(capture, capture) is not None:
        def mutate_native_failure(route, phase, key, value, *, remove=False):
            def mutate(data):
                lines = data[route]["samples"][phase]
                index = next(i for i, line in enumerate(lines) if line.startswith(NATIVE + " "))
                fields = lines[index].split()
                if remove:
                    fields = [field for field in fields if not field.startswith(f"{key}=")]
                else:
                    fields = [f"{key}={value}" if field.startswith(f"{key}=") else field
                              for field in fields]
                lines[index] = " ".join(fields)
            return mutate

        reject("missing native failure-cache byte limit", mutate_native_failure(
            "native_udp", "after_shutdown", "failure_byte_limit", None, remove=True))
        reject("wrong native failure-cache byte limit", mutate_native_failure(
            "native_udp", "after_shutdown", "failure_byte_limit", 8191))
        reject("charged empty native failure cache", mutate_native_failure(
            "native_udp", "after_shutdown", "failure_reserved_bytes", 1))
        reject("native failure-cache eviction without failures", mutate_native_failure(
            "native_udp", "after_shutdown", "failure_fifo_evictions", 1))
    if capture.get("schema") in ("q046-candidate-resource-capture-v5",
                                  "q046-candidate-resource-capture-v6",
                                  "q046-candidate-resource-capture-v7"):
        def mutate_hickory(route, phase, key, value):
            def mutate(data):
                lines = data[route]["samples"][phase]
                index = next(i for i, line in enumerate(lines)
                             if line.startswith("hickory_cache_ownership "))
                fields = lines[index].split()
                fields[:] = [f"{key}={value}" if field.startswith(f"{key}=") else field
                             for field in fields]
                lines[index] = " ".join(fields)
            return mutate

        def remove_hickory_sample(data):
            lines = data["iterative"]["samples"]["after_peer_release"]
            lines[:] = [line for line in lines
                        if not line.startswith("hickory_cache_ownership ")]

        def remove_hickory_field(data):
            lines = data["iterative"]["samples"]["after_peer_release"]
            index = next(i for i, line in enumerate(lines)
                         if line.startswith("hickory_cache_ownership "))
            lines[index] = " ".join(
                token for token in lines[index].split()
                if not token.startswith("ordinary_mtl_ladder_cache_bytes=")
            )

        reject("missing Hickory cache ownership", remove_hickory_sample)
        reject("incorrect Hickory recursor count", mutate_hickory(
            "iterative", "after_peer_release", "recursor_instances", 0))
        reject("Hickory cache entries exceed capacity", mutate_hickory(
            "iterative", "after_peer_release", "name_server_cache_entries", 65))
        if capture.get("schema") in ("q046-candidate-resource-capture-v6",
                                      "q046-candidate-resource-capture-v7"):
            reject("iterative release before the 3,200 ms target",
                   lambda c: c["iterative"].update(release_after_ms=ITERATIVE_RELEASE_MS - 1))
            reject("iterative release delayed by a full join interval",
                   lambda c: c["iterative"].update(release_after_ms=ITERATIVE_RELEASE_MS + ITERATIVE_JOIN_MS))
            reject("missing ordinary Hickory cache field", remove_hickory_field)
            for description, route, phase, key, value in (
                ("missing UDP fallback owner", "native_udp", "two_callers", "ordinary_resolver_instances", 1),
                ("extra managed DoT owner", "native_dot", "after_warm", "ordinary_resolver_instances", 2),
                ("ordinary Resolver retained at shutdown", "native_udp", "after_shutdown", "ordinary_resolver_instances", 1),
                ("unavailable ordinary Resolver count", "deadline_rejoin", "after_rejoin", "ordinary_resolver_instances", "unavailable"),
                ("ordinary response cache exceeds capacity", "native_udp", "two_callers", "ordinary_response_cache_entries", 1),
                ("unexpected ordinary response capacity", "native_dot", "after_warm", "ordinary_response_cache_capacity", 1),
                ("RRset validation cache exceeds capacity", "iterative", "after_peer_release", "validation_cache_entries", 1),
                ("MTL ladder byte charge exceeds capacity", "iterative", "after_peer_release", "mtl_ladder_cache_bytes", 1),
                ("ordinary MTL ladder entry count exceeds capacity", "native_udp", "two_callers", "ordinary_mtl_ladder_cache_entries", 1),
                ("ordinary validation sample replaced with unavailable", "native_udp", "after_shutdown", "ordinary_validation_cache_entries", "unavailable"),
            ):
                reject(description, mutate_hickory(route, phase, key, value))
    return rejected


def field_mapping(trial: dict, budgets: dict) -> list[dict]:
    """Pair only like units. Keep unobserved, unconfigured and different units explicit."""
    sample = next(row for row in trial["samples"]
                  if row["server"] == "explicit_udp" and row["phase"] == "two_callers")
    pool = sample["resolver_pool"]
    native = budgets["native_udp"]["two_callers"]
    forwarder = budgets["explicit_udp"]["two_callers"]

    def mapping(original, value, candidate, measured, result):
        return dict(original=original, original_value=value, candidate=candidate,
                    candidate_value=measured, result=result)

    return [
        mapping("configured.effective_workers", trial["configured"]["effective_workers"],
                "native.worker_limit / forwarder.active_limit", [native["worker_limit"], forwarder["active_limit"]],
                "Matched configured limit"),
        mapping("configured.resolver_queue_capacity", trial["configured"]["resolver_queue_capacity"],
                "native.foreground_queue_allowance / forwarder.queue_limit",
                [native["foreground_queue_allowance"], forwarder["queue_limit"]],
                "Matched allowance. The original task-pool saturation test is separate."),
        mapping("resolver_pool.sampled_queue_occupancy", pool["sampled_queue_occupancy"],
                "forwarder.queued_in_use", forwarder["queued_in_use"],
                "Both idle queues during the held flight. Native has no equivalent occupancy counter."),
        mapping("resolver_pool.worker_acquisition_waiters", pool["worker_acquisition_waiters"],
                "native.worker_acquisition_waiters", native["worker_acquisition_waiters"],
                "Measured only on Rust"),
        mapping("resolver_pool.sampled_flight_keys", pool["sampled_flight_keys"],
                "native.flights / forwarder.single_flights", [native["flights"], forwarder["single_flights"]],
                "Matched through release for both transports"),
        mapping("client_query_count_delta", trial["lifecycle"]["explicit_udp"]["client_query_count_delta"],
                "client_admission / resolver_counters", None, "Different counter scope"),
        mapping("cache.sampled_total_records", "DNS records", "cache_entries and cache_reserved_bytes",
                "entries and charged bytes", "Different units. Check publication and warm hits separately."),
        mapping("process.rss_bytes, open_file_descriptors and socket_file_descriptors",
                "sampled process totals",
                "resource_budget.rss_bytes / process_descriptors.open_fds / process_descriptors.socket_fds",
                "sampled RSS and process descriptor totals",
                "Both sides sample process totals, but this comparison does not pair raw counts or infer per-owner parity."),
        mapping("encrypted_connections", "busy and idle TLS entries",
                "managed_connections_reserved and managed_connections_claimed",
                "global and per-upstream reservations and claims",
                "The peer independently verifies reuse. Retirement timers are outside the match."),
        mapping("cache byte charges, failure entries, expiry records and upstream socket ownership",
                "unavailable", "cache_reserved_bytes, failure_entries, failure_expiry_records",
                "project-owned counters", "Other upstream sockets remain unattributed."),
        mapping("loopback QPM enforcement", "bypassed", "client_admission", "separate counters",
                "No matched admission pressure trial"),
        mapping("established TCP clients", [2, 1, 0], "waiters_in_use",
                [budgets["native_udp"][phase]["waiters_in_use"] for phase in HELD],
                "TCP closure precedes waiter expiry. The fourth sample includes the UDP rejoin."),
        mapping("resolver_pool.flight_limit", pool["flight_limit"], "native.foreground_flight_limit",
                native["foreground_flight_limit"], "An additional Rust ceiling"),
    ]


def hickory_field_mapping(first: dict, second: dict) -> list[dict]:
    """Map candidate-only Hickory cache fields to absent original gauges."""
    schema = first["schema"]
    if schema not in ("q046-candidate-resource-capture-v6",
                      "q046-candidate-resource-capture-v7"):
        return []
    routes = (*ROUTES, "iterative", "deadline_rejoin")
    samples = {
        label: {
            route: {phase: parse_report(lines)["hickory_cache_ownership"]
                    for phase, lines in capture[route]["samples"].items()}
            for route in routes
        }
        for label, capture in (("a", first), ("b", second))
    }
    result = []
    for field in HICKORY_FIELDS:
        values = {
            label: {
                route: {phase: record[field] for phase, record in checkpoints.items()}
                for route, checkpoints in observations.items()
            }
            for label, observations in samples.items()
        }
        owner = "ordinary_hickory_resolver" if field.startswith("ordinary_") else "iterative"
        original_field = field.removeprefix("ordinary_") if owner.startswith("ordinary_") else field
        result.append(dict(
            original=f"original.{owner}.hickory_cache_ownership.{original_field}",
            original_value="not exposed by the original resource report",
            candidate=f"hickory_cache_ownership.{field}",
            candidate_value=values,
            result="Candidate-only field. The original has no equivalent gauge; no parity claim is made.",
        ))
    if schema == "q046-candidate-resource-capture-v7":
        values = {
            label: {
                route: {
                    phase: parse_report(lines)["explicit_peer_socket_ownership"]
                    for phase, lines in capture[route]["samples"].items()
                }
                for route in ("explicit_udp", "explicit_dot")
            }
            for label, capture in (("a", first), ("b", second))
        }
        result.append(dict(
            original="upstream socket ownership",
            original_value="not exposed by the original resource report",
            candidate="explicit_peer_socket_ownership",
            candidate_value=values,
            result="Candidate-only field. The original has no equivalent gauge; no parity claim is made.",
        ))
    return result


def native_failure_field_mapping(first: dict, second: dict) -> dict | None:
    """Record native failure-cache budget fields when schema 7 reports them."""
    routes = tuple(route for route in (*ROUTES, "iterative", "deadline_rejoin")
                   if not route.startswith("explicit_"))
    captures = (("a", first), ("b", second))
    versions = {
        parse_report(lines)[NATIVE]["version"]
        for _, capture in captures
        for route in routes
        for lines in capture[route]["samples"].values()
    }
    if versions == {6}:
        return None
    if versions != {7}:
        fail("candidate captures mix native failure-cache report versions")
    fields = ("failure_byte_limit", "failure_reserved_bytes", "failure_fifo_evictions")
    values = {
        label: {
            route: {
                phase: {field: parse_report(lines)[NATIVE][field] for field in fields}
                for phase, lines in capture[route]["samples"].items()
            }
            for route in routes
        }
        for label, capture in captures
    }
    return dict(
        original="native failure-cache byte and eviction ownership",
        original_value="not exposed by the original resource report",
        candidate=f"native_resource_budget.{', '.join(fields)}",
        candidate_value=values,
        result="Candidate-only charged-byte and FIFO telemetry. Charges estimate retained key and metadata bytes, not allocator or process RSS.",
    )


def comparison_report(first, second, original, comparison, paths, budgets, controls):
    trial = original["trials"]["a"]
    lifecycles = {}
    for route, counterpart in ROUTES.items():
        row = first[route]
        peer = trial["lifecycle"][counterpart]
        lifecycles[route] = {
            "original_route": counterpart,
            "original_peer_queries": peer["peer_queries"],
            "candidate_peer_queries": row["peer_queries"],
            "post_release_queries_each": row["post_release_peer_queries"],
            "warm_queries_each": row["warm"]["peer_queries"],
            "rejoin_wire_identical": row["surviving_udp_reply"] == peer["surviving_udp_reply"],
            "warm_wire_identical": row["warm"]["reply"] == trial["warm"][counterpart]["reply"],
            "rejoin_ttl": reply_ttl(row["surviving_udp_reply"], counterpart),
            "warm_ttl": reply_ttl(row["warm"]["reply"], counterpart, warm=True),
            "candidate_waiters": {phase: budgets[route][phase]["waiters_in_use"] for phase in HELD},
            "quiescent_after_shutdown": budgets[route]["after_shutdown"]["quiescent"],
        }
        if route.endswith("_dot"):
            lifecycles[route]["reuse"] = row["tls_reuse"]
    deadline = first["deadline_rejoin"]
    lifecycles["deadline_rejoin"] = {key: value for key, value in deadline.items() if key != "samples"}
    has_iterative = "iterative" in first
    if has_iterative:
        iterative = first["iterative"]
        original_iterative = trial["lifecycle"]["native"]
        iterative_budgets = budgets["iterative"]
        lifecycles["iterative"] = {
            "original_route": "native_iterative",
            "original_client_timeout_ms": original_iterative["client_timeout_ms"],
            "candidate_client_timeout_ms": iterative["client_timeout_ms"],
            "candidate_dns_request_timeout_ms": iterative["dns_request_timeout_ms"],
            "client_deadline_parity": (
                original_iterative["client_timeout_ms"] == iterative["client_timeout_ms"]
                == iterative["dns_request_timeout_ms"]
            ),
            "original_bootstrap_queries": original_iterative["bootstrap_queries"],
            "candidate_bootstrap_queries": iterative["bootstrap_queries"],
            "candidate_bootstrap_query_names": iterative["bootstrap_query_names"],
            "candidate_peer_queries_before_release": iterative["peer_queries_before_release"],
            "post_release_queries_each": iterative["post_release_peer_queries"],
            "candidate_warm_queries": iterative["warm_peer_queries"],
            "rejoin_wire_identical": iterative["surviving_udp_reply"] == original_iterative["surviving_udp_reply"],
            "candidate_warm_ttl": reply_ttl(iterative["warm_reply"], "native", warm=True),
            "candidate_waiters": {phase: iterative_budgets[phase]["waiters_in_use"] for phase in ITERATIVE_HELD},
            "quiescent_after_shutdown": iterative_budgets["after_shutdown"]["quiescent"],
        }
    result = {
        "schema": ("q046-resource-comparison-v7" if first["schema"].endswith("v7") else
                   "q046-resource-comparison-v6" if first["schema"].endswith("v6") else
                   "q046-resource-comparison-v5" if first["schema"].endswith("v5") else
                   "q046-resource-comparison-v4" if first["schema"].endswith("v4") else
                   "q046-resource-comparison-v3" if has_iterative else "q046-resource-comparison-v2"),
        "case_id": CASE,
        "verdict": ("Configured UDP and DoT lifecycles, iterative root-to-leaf rejoin, warm replies, same-stream DoT reuse and deadline outcomes matched in both trials."
                    if has_iterative else
                    "Configured UDP and DoT rejoin, warm replies, same-stream DoT reuse and deadline outcomes matched in both trials."),
        "candidate_source_commit": first["source_commit"],
        "candidate_daemon_sha256": first["daemon_sha256"],
        "lockfile_sha256": first["lockfile_sha256"], "input_sha256": first["input_sha256"],
        "rustc": first["rustc"], "target": first["target"], "features": "default",
        "candidate_captures": {
            label: {"process_id": capture["capture_process_id"], "sha256": sha(path)}
            for label, capture, path in zip(("a", "b"), (first, second), paths, strict=True)
        },
        "original_source_commit": comparison["source_commit"],
        "original_dns_server_commit": comparison["dns_server_commit"],
        "original_technitium_library_commit": comparison["technitium_library_commit"],
        "original_captures": comparison["capture_sha256"],
        "original_observations_sha256": comparison["observations_sha256"],
        "field_mapping": field_mapping(trial, budgets),
        "lifecycle_comparison": lifecycles,
        "scope": [
            "Both Rust implementations use the original explicit peer of the same transport as the counterpart.",
            "The deadline schedule compares timeout status, EDE, shared work and both successful UDP wires. Only Rust repeats it warm.",
            "Original forced idle retirement and Rust shutdown release are distinct checks.",
            "No equivalence inferred for waiter visibility, RSS, FD/socket totals or performance.",
        ],
        "compatibility_decision": {
            "deviation_id": "S01-RESOURCE-NATIVE-REPEAT",
            "status": "superseded observation pending independent review",
            "original_iterative_only": trial["lifecycle"]["native"],
            "reason": "The old observer first drained queued packets after it answered. The retry was already queued before release. No intentional post-release behavior difference is established.",
            "ttl": "Rust rounds remaining lifetime to nearest seconds with ties to even. Configured UDP and DoT warm replies match the original byte for byte; the iterative warm reply is candidate-only.",
        },
        "negative_controls_rejected": controls,
        "independent_review": "pending",
    }
    if first["schema"].endswith(("v4", "v5", "v6", "v7")):
        result["native_socket_ownership"] = {
            route: {phase: parse_report(lines)["native_socket_ownership"]
                    for phase, lines in first[route]["samples"].items()}
            for route in (*ROUTES, "iterative", "deadline_rejoin")
        }
        result["scope"].append(
            "Native non-pool UDP/TCP owners and connecting attempts are candidate-only observations. "
            "They are separate from managed encrypted-pool reservations and process-wide descriptors. "
            "This socket record does not measure other transports or internal Hickory cache residency.")
    if first["schema"].endswith(("v5", "v6", "v7")):
        result["hickory_cache_ownership"] = {
            route: {phase: parse_report(lines)["hickory_cache_ownership"]
                    for phase, lines in first[route]["samples"].items()}
            for route in (*ROUTES, "iterative", "deadline_rejoin")
        }
        if first["schema"].endswith(("v6", "v7")):
            candidate_only = hickory_field_mapping(first, second)
            failure_mapping = native_failure_field_mapping(first, second)
            if failure_mapping is not None:
                candidate_only.append(failure_mapping)
            result["candidate_only_field_mapping"] = candidate_only
            lifecycles["iterative"]["release_after_ms"] = {
                "target": ITERATIVE_RELEASE_MS,
                "exclusive_upper_bound": ITERATIVE_RELEASE_MS + ITERATIVE_JOIN_MS,
                "a": first["iterative"]["release_after_ms"],
                "b": second["iterative"]["release_after_ms"],
            }
            result["scope"].append(
                "The candidate-only Hickory record covers iterative Recursors and ordinary Resolver owners. Response-cache counts are approximate. RRset validation, MTL ladder, name-server, and connection occupancy use nonblocking samples; a busy owner registry or cache lock is unavailable, never zero. The record reports no response-cache byte charges or equivalent Technitium owner gauges.")
        else:
            result["scope"].append(
                "The candidate-only Hickory recursor record reports approximate response-cache residency and nonblocking name-server/connection-cache occupancy. It does not report byte charges, process memory, or equivalent Technitium owner gauges.")
    if first["schema"].endswith("v7"):
        result["explicit_peer_socket_ownership"] = {
            route: {phase: parse_report(lines)["explicit_peer_socket_ownership"]
                    for phase, lines in first[route]["samples"].items()}
            for route in ("explicit_udp", "explicit_dot")
        }
        result["scope"].append(
            "Direct explicit-peer UDP/TCP socket ownership is measured separately from native Hickory sockets and managed encrypted-pool reservations. The original does not expose an equivalent socket-owner gauge, so these counts are candidate-only.")
    if has_iterative:
        result["candidate_network_namespaces"] = [first["network_namespace"], second["network_namespace"]]
        result["scope"].insert(1,
            "The candidate exercises native iterative root NS work and a held terminal A query against a synthetic root. Its exact five-query bootstrap sequence is checked for this fixture; peer counts are not compared with the pinned original. Both the resolver client and DNS listener deadlines match the retained original's 10,000 ms window, and the terminal flight is held beyond the former 2,900 ms cap. Warm-cache peer work is candidate-only because the original iterative run did not measure a warm read.")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate_a", type=Path)
    parser.add_argument("candidate_b", type=Path)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--original-comparison", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    paths = (args.candidate_a, args.candidate_b)
    first, second = map(read_json, paths)
    original, comparison = read_json(args.original), read_json(args.original_comparison)
    validate_original(original, comparison, sha(args.original))
    trials = original["trials"]
    candidate_commit = paired_candidate_source_commit(first, second)
    schema = first.get("schema")
    if schema not in ("q046-candidate-resource-capture-v2", "q046-candidate-resource-capture-v3",
                      "q046-candidate-resource-capture-v4", "q046-candidate-resource-capture-v5",
                      "q046-candidate-resource-capture-v6", "q046-candidate-resource-capture-v7"):
        fail("unsupported candidate resource capture schema")
    for capture in (first, second):
        expect(capture, "candidate", schema=schema, case_id=CASE,
               source_commit=candidate_commit, input_sha256=original["source_digests"]["input_sha256"],
               rustc="1.99.1")
        if not isinstance(capture.get("target"), str) or "-linux-" not in capture["target"]:
            fail("expected a Linux target")
        digest(capture["daemon_sha256"])
        digest(capture["lockfile_sha256"])
        if type(capture.get("capture_process_id")) is not int or capture["capture_process_id"] <= 0:
            fail("missing candidate process identity")
    if schema.endswith(("v3", "v4", "v5", "v6", "v7")):
        paired_candidate_namespaces(first, second)
    budgets = validate_candidate(first, trials["a"])
    validate_candidate(second, trials["b"])
    if first["capture_process_id"] == second["capture_process_id"]:
        fail("candidate captures reused a process")
    if stable_projection(first) != stable_projection(second):
        fail("candidate build, ownership or lifecycle fields differ across runs")
    controls = exercise_controls(first, trials["a"]) if args.controls else []
    result = comparison_report(first, second, original, comparison, paths, budgets, controls)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for label, path in zip(("a", "b"), paths, strict=True):
        target = args.output_dir / f"candidate-resource-report-{label}.json"
        if path.resolve() != target.resolve():
            target.write_bytes(path.read_bytes())
    (args.output_dir / "candidate-resource-comparison.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"verdict": result["verdict"],
                      "field_mappings": len(result["field_mapping"]),
                      "candidate_only_field_mappings": len(result.get("candidate_only_field_mapping", ())),
                      "candidate_captures": 2, "negative_controls_rejected": len(controls),
                      "review_status": result["independent_review"]}))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError) as error:
        print(f"Q046 resource comparison: {error}", file=sys.stderr)
        raise SystemExit(1)
