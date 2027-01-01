"""Source identity and descriptor availability controls for the Q046 comparator."""

import json
from pathlib import Path
import unittest

from compare_q046_resource_reporting import (
    ROUTES, EvidenceError, exercise_controls, hickory_field_mapping, paired_candidate_namespaces,
    paired_candidate_source_commit, validate_iterative_deadline, validate_sample,
)


FOLDER = Path(__file__).resolve().parents[2] / "evidence/material-improvements"


def schema_six_capture() -> dict:
    """Keep v6-focused unit cases independent of the current v7 fixture."""
    capture = json.loads((FOLDER / "candidate-resource-report-a.json").read_bytes())
    for route in (*ROUTES, "iterative", "deadline_rejoin"):
        for lines in capture[route]["samples"].values():
            lines[:] = [line for line in lines
                        if not line.startswith("explicit_peer_socket_ownership ")]
            for index, line in enumerate(lines):
                if not line.startswith("native_resource_budget "):
                    continue
                fields = ["version=6" if token == "version=7" else
                          "failure_byte_limit=unconfigured" if token.startswith("failure_byte_limit=") else token
                          for token in line.split()
                          if not token.startswith(("failure_reserved_bytes=", "failure_fifo_evictions="))]
                lines[index] = " ".join(fields)
    capture["schema"] = "q046-candidate-resource-capture-v6"
    return capture


def schema_seven_capture() -> dict:
    capture = schema_six_capture()
    capture["schema"] = "q046-candidate-resource-capture-v7"
    for route in ("native_udp", "native_dot", "iterative", "deadline_rejoin"):
        for lines in capture[route]["samples"].values():
            index = next(i for i, line in enumerate(lines)
                         if line.startswith("native_resource_budget "))
            fields = lines[index].split()
            byte_limit = next(int(field.partition("=")[2]) for field in fields
                              if field.startswith("cache_byte_limit="))
            fields = ["version=7" if field == "version=6" else
                      f"failure_byte_limit={min(byte_limit, 1024 * 1024)}"
                      if field == "failure_byte_limit=unconfigured" else field for field in fields]
            fields.extend(("failure_reserved_bytes=0", "failure_fifo_evictions=0"))
            lines[index] = " ".join(fields)
    for route in ("explicit_udp", "explicit_dot"):
        for phase, lines in capture[route]["samples"].items():
            udp = int(route == "explicit_udp" and phase in {
                "two_callers", "after_first_disconnect", "after_both_disconnect", "after_rejoin",
            })
            lines.append(
                "explicit_peer_socket_ownership version=1 sampling=best_effort "
                f"udp_sockets={udp} tcp_streams=0 tcp_connecting=0 "
                f"quiescent={str(not bool(udp)).lower()}"
            )
    return capture


class DescriptorAvailabilityTests(unittest.TestCase):
    def setUp(self):
        capture = schema_six_capture()
        self.lines = capture["native_udp"]["samples"]["after_shutdown"]

    def sample(self, fields):
        lines = [
            "process_descriptors version=1 sampling=best_effort ownership=process_total " + fields
            if line.startswith("process_descriptors ") else line
            for line in self.lines
        ]
        return validate_sample("native_udp", "after_shutdown", lines, 0, False,
                               require_sockets=True, require_hickory=True,
                               extended_hickory=True)

    def test_unavailable_sample_retains_unavailable_sampler(self):
        measured = self.sample("open_fds=3 socket_fds=1 sampler_fd_included=1")
        unavailable = self.sample(
            "open_fds=unavailable socket_fds=unavailable sampler_fd_included=unavailable")
        self.assertEqual(measured, unavailable)

    def test_unavailable_sample_cannot_claim_a_sampler_descriptor(self):
        with self.assertRaisesRegex(EvidenceError, "sampler_fd_included"):
            self.sample("open_fds=unavailable socket_fds=unavailable sampler_fd_included=1")

    def test_measured_sample_requires_numeric_sampler_inclusion(self):
        for marker in ("unavailable", "0", "true"):
            with self.subTest(marker=marker), self.assertRaisesRegex(EvidenceError, "sampler_fd_included"):
                self.sample(f"open_fds=3 socket_fds=1 sampler_fd_included={marker}")

    def test_partially_available_counts_cannot_be_a_sample(self):
        for fields in (
            "open_fds=3 socket_fds=unavailable sampler_fd_included=1",
            "open_fds=unavailable socket_fds=0 sampler_fd_included=unavailable",
        ):
            with self.subTest(fields=fields), self.assertRaisesRegex(EvidenceError, "invalid process descriptor"):
                self.sample(fields)


class NativeSocketOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.capture = schema_six_capture()

    def sample(self, route, phase, fields=None):
        lines = [
            line for line in self.capture[route]["samples"][phase]
            if not line.startswith("native_socket_ownership ")
        ]
        if fields is not None:
            lines.append("native_socket_ownership " + fields)
        held = phase == "two_callers"
        return validate_sample(route, phase, lines, 2 if held else 0, held,
                               require_sockets=True, require_hickory=True,
                               extended_hickory=True)

    def fields(self, **updates):
        values = dict(version=1, sampling="best_effort", scope="native_non_pool_udp_tcp",
                      udp_sockets=1, tcp_streams=0, tcp_connecting=0, quiescent="false",
                      other_transports="unavailable")
        values.update(updates)
        return " ".join(f"{key}={value}" for key, value in values.items())

    def test_held_udp_and_drained_native_owners_are_measured_separately(self):
        self.sample("native_udp", "two_callers", self.fields())
        self.sample("native_udp", "after_peer_release", self.fields(udp_sockets=0, quiescent="true"))

    def test_missing_native_socket_sample_cannot_supply_a_measured_zero(self):
        with self.assertRaisesRegex(EvidenceError, "missing or unexpected reports"):
            self.sample("native_udp", "two_callers")

    def test_wrong_owner_scope_and_unmeasured_zero_are_rejected(self):
        for updates in ({"scope": "process_total"}, {"other_transports": 0}, {"udp_sockets": "true"}):
            with self.subTest(updates=updates), self.assertRaises(EvidenceError):
                self.sample("native_udp", "two_callers", self.fields(**updates))

    def test_managed_tls_is_not_counted_again_as_native_tcp(self):
        self.sample("native_dot", "two_callers", self.fields(udp_sockets=0, quiescent="true"))
        with self.assertRaisesRegex(EvidenceError, "tcp_streams"):
            self.sample("native_dot", "two_callers", self.fields(udp_sockets=0, tcp_streams=1))

    def test_inactive_native_monitor_reports_unavailable(self):
        self.sample("explicit_udp", "two_callers", "unavailable=true")
        for fields in ("unavailable=1", self.fields(udp_sockets=0, quiescent="true")):
            with self.subTest(fields=fields), self.assertRaisesRegex(EvidenceError, "inactive native sockets"):
                self.sample("explicit_udp", "two_callers", fields)


class HickoryCacheOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.capture = schema_six_capture()

    def sample(self, route, phase, fields):
        lines = [
            line for line in self.capture[route]["samples"][phase]
            if not line.startswith("hickory_cache_ownership ")
        ]
        lines.append("hickory_cache_ownership " + fields)
        held = phase == "two_callers"
        return validate_sample(route, phase, lines, 2 if held else 0, held,
                               require_sockets=True, require_hickory=True,
                               extended_hickory=True)

    def fields(self, **updates):
        values = dict(
            version=2,
            sampling="best_effort",
            recursor_instances=1,
            response_cache_entries=0,
            response_cache_capacity=0,
            validated_response_cache_entries=0,
            validated_response_cache_capacity=0,
            validation_cache_entries=0,
            validation_cache_capacity=0,
            mtl_ladder_cache_entries=0,
            mtl_ladder_cache_bytes=0,
            mtl_ladder_cache_entry_capacity=0,
            mtl_ladder_cache_byte_capacity=0,
            name_server_cache_entries=1,
            name_server_cache_capacity=64,
            connection_cache_entries=1,
            connection_cache_capacity=64,
            ordinary_resolver_instances=0,
            ordinary_response_cache_entries=0,
            ordinary_response_cache_capacity=0,
            ordinary_validation_cache_entries=0,
            ordinary_validation_cache_capacity=0,
            ordinary_mtl_ladder_cache_entries=0,
            ordinary_mtl_ladder_cache_bytes=0,
            ordinary_mtl_ladder_cache_entry_capacity=0,
            ordinary_mtl_ladder_cache_byte_capacity=0,
        )
        values.update(updates)
        return " ".join(f"{key}={value}" for key, value in values.items())

    def test_iterative_cache_residency_is_scoped_and_lock_contention_is_unavailable(self):
        self.sample("iterative", "two_callers", self.fields())
        self.sample("iterative", "two_callers",
                    self.fields(name_server_cache_entries="unavailable"))

    def test_non_iterative_routes_report_measured_absence(self):
        self.sample(
            "explicit_udp", "two_callers",
            self.fields(recursor_instances=0, name_server_cache_entries=0,
                        name_server_cache_capacity=0, connection_cache_entries=0,
                        connection_cache_capacity=0),
        )

    def test_wrong_capacity_and_incomplete_schema_are_rejected(self):
        for fields, reason in (
            (self.fields(name_server_cache_capacity=65), "name_server_cache_capacity"),
            (self.fields(validation_cache_entries=1), "validation_cache_entries"),
            (self.fields(mtl_ladder_cache_bytes=1), "mtl_ladder_cache_bytes"),
            (self.fields(ordinary_resolver_instances="unavailable"), "ordinary_resolver_instances"),
            ("version=2 sampling=best_effort recursor_instances=1", "record fields differ"),
            (self.fields(unreviewed_metric=0), "record fields differ"),
        ):
            with self.subTest(fields=fields), self.assertRaisesRegex(EvidenceError, reason):
                self.sample("iterative", "two_callers", fields)

    def test_ordinary_response_cache_cannot_exceed_its_capacity(self):
        fields = self.fields(
            recursor_instances=0,
            name_server_cache_entries=0,
            name_server_cache_capacity=0,
            connection_cache_entries=0,
            connection_cache_capacity=0,
            ordinary_resolver_instances=2,
            ordinary_response_cache_entries=1,
            ordinary_response_cache_capacity=0,
        )
        with self.assertRaisesRegex(EvidenceError, "ordinary_response_cache_entries"):
            self.sample("native_udp", "two_callers", fields)

    def test_candidate_only_fields_are_mapped_to_missing_original_gauges(self):
        line = "hickory_cache_ownership " + self.fields()
        capture = {"schema": "q046-candidate-resource-capture-v6"}
        for route in (*ROUTES, "iterative", "deadline_rejoin"):
            capture[route] = {"samples": {"after_peer_release": [line]}}

        mappings = hickory_field_mapping(capture, capture)
        self.assertEqual(len(mappings), 24)
        self.assertEqual(
            {row["original_value"] for row in mappings},
            {"not exposed by the original resource report"},
        )
        self.assertTrue(all("no parity claim" in row["result"] for row in mappings))

    def test_schema_five_mapping_stays_historical(self):
        capture = {"schema": "q046-candidate-resource-capture-v5"}
        self.assertEqual(hickory_field_mapping(capture, capture), [])

    def test_schema_five_capture_is_not_promoted_to_extended_fields(self):
        path = FOLDER / "q046-schema-5-6786ae5a/candidate-resource-report-a.json"
        historical = json.loads(path.read_bytes())
        self.assertEqual(historical["schema"], "q046-candidate-resource-capture-v5")
        lines = historical["native_udp"]["samples"]["after_shutdown"]
        validate_sample("native_udp", "after_shutdown", lines, 0, False,
                        require_sockets=True, require_hickory=True)
        with self.assertRaisesRegex(EvidenceError, "record fields differ"):
            validate_sample("native_udp", "after_shutdown", lines, 0, False,
                            require_sockets=True, require_hickory=True, extended_hickory=True)


class ExplicitPeerSocketOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.capture = schema_six_capture()

    def sample(self, route, phase, ownership):
        lines = list(self.capture[route]["samples"][phase])
        lines.append("explicit_peer_socket_ownership " + ownership)
        held = phase == "two_callers"
        return validate_sample(route, phase, lines, 2 if held else 0, held,
                               require_sockets=True, require_hickory=True,
                               extended_hickory=True, explicit_socket_ownership=True)

    def test_direct_udp_owner_is_separate_and_drains(self):
        self.sample("explicit_udp", "two_callers",
                    "version=1 sampling=best_effort udp_sockets=1 tcp_streams=0 "
                    "tcp_connecting=0 quiescent=false")
        self.sample("explicit_udp", "after_peer_release",
                    "version=1 sampling=best_effort udp_sockets=0 tcp_streams=0 "
                    "tcp_connecting=0 quiescent=true")

    def test_managed_dot_is_not_counted_as_direct_tcp(self):
        self.sample("explicit_dot", "two_callers",
                    "version=1 sampling=best_effort udp_sockets=0 tcp_streams=0 "
                    "tcp_connecting=0 quiescent=true")

    def test_missing_or_unexpected_direct_socket_is_rejected(self):
        base = list(self.capture["explicit_udp"]["samples"]["two_callers"])
        with self.assertRaisesRegex(EvidenceError, "missing or unexpected reports"):
            validate_sample("explicit_udp", "two_callers", base, 2, True,
                            require_sockets=True, require_hickory=True,
                            extended_hickory=True, explicit_socket_ownership=True)
        for value in (
            "version=1 sampling=best_effort udp_sockets=0 tcp_streams=0 "
            "tcp_connecting=0 quiescent=true",
            "version=1 sampling=best_effort udp_sockets=1 tcp_streams=1 "
            "tcp_connecting=0 quiescent=false",
        ):
            with self.subTest(value=value), self.assertRaisesRegex(EvidenceError, "explicit_udp"):
                self.sample("explicit_udp", "two_callers", value)

    def test_schema_seven_controls_reject_owner_and_quiescence_mismatches(self):
        capture = json.loads(json.dumps(self.capture))
        capture["schema"] = "q046-candidate-resource-capture-v7"
        for route in ("explicit_udp", "explicit_dot"):
            for phase, lines in capture[route]["samples"].items():
                udp = int(route == "explicit_udp" and phase in {
                    "two_callers", "after_first_disconnect", "after_both_disconnect", "after_rejoin",
                })
                lines.append(
                    "explicit_peer_socket_ownership version=1 sampling=best_effort "
                    f"udp_sockets={udp} tcp_streams=0 tcp_connecting=0 "
                    f"quiescent={str(not bool(udp)).lower()}"
                )

        mappings = hickory_field_mapping(capture, capture)
        self.assertEqual(len(mappings), 25)
        explicit_mapping = mappings[-1]
        self.assertEqual(explicit_mapping["candidate"], "explicit_peer_socket_ownership")
        self.assertEqual(
            explicit_mapping["original_value"],
            "not exposed by the original resource report",
        )

        original = json.loads((FOLDER / "original-resource-reporting/observations.json").read_bytes())
        rejected = exercise_controls(capture, original["trials"]["a"])
        self.assertIn("missing explicit-peer socket ownership", rejected)
        self.assertIn("held explicit UDP owner omitted", rejected)
        self.assertIn("explicit UDP owner retained after release", rejected)
        self.assertIn("managed DoT double counted as explicit TCP", rejected)
        self.assertIn("missing ordinary Hickory cache field", rejected)
        self.assertIn("incorrect Hickory recursor count", rejected)


class NativeFailureCacheReportingTests(unittest.TestCase):
    def setUp(self):
        self.capture = schema_six_capture()

    def sample(self, *, failure_byte_limit=8192, failure_reserved_bytes=0,
               failure_fifo_evictions=0, include_limit=True):
        lines = list(self.capture["native_udp"]["samples"]["after_shutdown"])
        index = next(i for i, line in enumerate(lines) if line.startswith("native_resource_budget "))
        fields = []
        for token in lines[index].split():
            if token.startswith(('failure_reserved_bytes=', 'failure_fifo_evictions=')):
                continue
            if token == "version=6":
                fields.append("version=7")
            elif token == "failure_byte_limit=unconfigured":
                if include_limit:
                    fields.append(f"failure_byte_limit={failure_byte_limit}")
            else:
                fields.append(token)
        if include_limit and not any(field.startswith("failure_byte_limit=") for field in fields):
            fields.append(f"failure_byte_limit={failure_byte_limit}")
        fields.extend((f"failure_reserved_bytes={failure_reserved_bytes}",
                       f"failure_fifo_evictions={failure_fifo_evictions}"))
        lines[index] = " ".join(fields)
        return validate_sample("native_udp", "after_shutdown", lines, 0, False,
                               require_sockets=True, require_hickory=True,
                               extended_hickory=True)

    def test_native_v7_failure_budget_accepts_the_measured_empty_state(self):
        row = self.sample()
        self.assertEqual(row["failure_byte_limit"], 8192)
        self.assertEqual(row["failure_reserved_bytes"], 0)
        self.assertEqual(row["failure_fifo_evictions"], 0)

    def test_native_v7_failure_budget_rejects_missing_or_inconsistent_values(self):
        for updates in (
            {"include_limit": False},
            {"failure_byte_limit": 8191},
            {"failure_reserved_bytes": 1},
            {"failure_fifo_evictions": 1},
        ):
            with self.subTest(updates=updates), self.assertRaisesRegex(
                EvidenceError, "invalid native failure-cache accounting|native_resource_budget field"
            ):
                self.sample(**updates)

    def test_v7_negative_controls_cover_failure_budget_and_fifo_evictions(self):
        capture = schema_seven_capture()
        original = json.loads((FOLDER / "original-resource-reporting/observations.json").read_bytes())
        rejected = exercise_controls(capture, original["trials"]["a"])
        self.assertEqual(len(rejected), 67)
        self.assertIn("missing native failure-cache byte limit", rejected)
        self.assertIn("wrong native failure-cache byte limit", rejected)
        self.assertIn("charged empty native failure cache", rejected)
        self.assertIn("native failure-cache eviction without failures", rejected)


class CandidateNamespaceIdentityTests(unittest.TestCase):
    def test_isolated_trials_name_distinct_network_namespaces(self):
        namespaces = ["net:[4026533000]", "net:[4026533001]"]
        self.assertEqual(paired_candidate_namespaces(
            {"network_namespace": namespaces[0]}, {"network_namespace": namespaces[1]}), namespaces)

    def test_missing_or_malformed_namespace_cannot_establish_isolation(self):
        for namespace in (None, "", "isolated", "net:[0]", "net:[-1]", "net:[1]\n", 1):
            for position in (0, 1):
                trials = [{"network_namespace": "net:[1]"}, {"network_namespace": "net:[2]"}]
                trials[position]["network_namespace"] = namespace
                with self.subTest(namespace=namespace, position=position), self.assertRaisesRegex(
                        EvidenceError, "namespace is missing or malformed"):
                    paired_candidate_namespaces(*trials)

    def test_reused_namespace_cannot_establish_independent_trials(self):
        with self.assertRaisesRegex(EvidenceError, "reused a network namespace"):
            paired_candidate_namespaces(
                {"network_namespace": "net:[1]"}, {"network_namespace": "net:[1]"})


class HistoricalSchemaSixTests(unittest.TestCase):
    def test_schema_six_reports_remain_archived_with_their_source_identity(self):
        archive = FOLDER / "q046-schema-6-6b5c4855"
        comparison = json.loads((archive / "candidate-resource-comparison.json").read_bytes())
        self.assertEqual(comparison["schema"], "q046-resource-comparison-v6")
        source_commit = "6b5c4855229d685cae36439d2586706fa4797f4f"
        self.assertEqual(comparison["candidate_source_commit"], source_commit)
        for label in ("a", "b"):
            capture = json.loads((archive / f"candidate-resource-report-{label}.json").read_bytes())
            self.assertEqual(capture["schema"], "q046-candidate-resource-capture-v6")
            self.assertEqual(capture["source_commit"], source_commit)


class CandidateSourceIdentityTests(unittest.TestCase):
    def test_candidate_revision_can_differ_from_original_capture_revision(self):
        current = "a" * 40
        original_observer_revision = "b" * 40
        self.assertNotEqual(current, original_observer_revision)
        self.assertEqual(
            paired_candidate_source_commit(
                {"source_commit": current}, {"source_commit": current}),
            current,
        )

    def test_candidate_trials_must_name_the_same_revision(self):
        with self.assertRaisesRegex(EvidenceError, "different source commits"):
            paired_candidate_source_commit(
                {"source_commit": "a" * 40}, {"source_commit": "b" * 40})

    def test_candidate_revision_must_be_a_commit_digest(self):
        with self.assertRaisesRegex(EvidenceError, "invalid 40-character digest"):
            paired_candidate_source_commit(
                {"source_commit": "not-a-commit"}, {"source_commit": "not-a-commit"})


class IterativeDeadlineTests(unittest.TestCase):
    def test_candidate_uses_the_pinned_ten_second_window_after_old_cap(self):
        validate_iterative_deadline(
            {"client_timeout_ms": 10_000, "dns_request_timeout_ms": 10_000,
             "release_after_ms": 3_200},
            {"client_timeout_ms": 10_000},
        )

    def test_release_timing_must_stay_inside_one_join_interval(self):
        candidate = {"client_timeout_ms": 10_000, "dns_request_timeout_ms": 10_000,
                     "join_observation_ms": 100}
        original = {"client_timeout_ms": 10_000}
        for elapsed in (3_200, 3_203, 3_299):
            with self.subTest(elapsed=elapsed):
                validate_iterative_deadline(dict(candidate, release_after_ms=elapsed), original,
                                            bounded_release=True)
        for elapsed in (3_199, 3_300, 10_000, True, None):
            with self.subTest(elapsed=elapsed), self.assertRaises(EvidenceError):
                validate_iterative_deadline(dict(candidate, release_after_ms=elapsed), original,
                                            bounded_release=True)

    def test_short_candidate_deadline_is_rejected(self):
        with self.assertRaisesRegex(EvidenceError, "10,000 ms original"):
            validate_iterative_deadline(
                {"client_timeout_ms": 2_900, "dns_request_timeout_ms": 10_000,
                 "release_after_ms": 3_200},
                {"client_timeout_ms": 10_000},
            )

    def test_short_listener_deadline_is_rejected(self):
        with self.assertRaisesRegex(EvidenceError, "resolver and listener deadlines"):
            validate_iterative_deadline(
                {"client_timeout_ms": 10_000, "dns_request_timeout_ms": 3_000,
                 "release_after_ms": 3_200},
                {"client_timeout_ms": 10_000},
            )

    def test_early_release_does_not_prove_the_old_cap_is_closed(self):
        with self.assertRaisesRegex(EvidenceError, "former 2,900 ms deadline"):
            validate_iterative_deadline(
                {"client_timeout_ms": 10_000, "dns_request_timeout_ms": 10_000,
                 "release_after_ms": 2_900},
                {"client_timeout_ms": 10_000},
            )


if __name__ == "__main__":
    unittest.main()
