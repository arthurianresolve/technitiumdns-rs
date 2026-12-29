"""Mutation controls for the Q045 paired-interface evidence verifier."""

import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import check_paired_interface_udp as evidence


class PairedInterfaceUdpTests(unittest.TestCase):
    def setUp(self):
        self.report = json.loads(evidence.DEFAULT_REPORT.read_bytes())
        self.current_report = json.loads(evidence.CURRENT_REPORT.read_bytes())
        self.requalified_report = json.loads(evidence.REQUALIFIED_REPORT.read_bytes())

    def test_submitted_report_passes(self):
        evidence.load_pinned_report(evidence.DEFAULT_REPORT)

    def test_alternate_reference_source_must_reconcile_with_summary(self):
        altered = copy.deepcopy(self.report)
        observation = next(row for row in altered['reply_observations']
                           if row['actor'] == 'reference' and row['family'] == 6 and
                           row['source']['address'] != 'fe80::53')
        observation['source']['address'] = 'fe80::abcd'
        with self.assertRaisesRegex(ValueError, 'historical C# alternate reply endpoint'):
            evidence.validate_report(altered)

    def test_report_digest_pin_rejects_normalized_observation_mutation(self):
        altered = copy.deepcopy(self.report)
        observation = next(row for row in altered['reply_observations']
                           if row['actor'] == 'reference' and row['family'] == 6 and
                           row['source']['address'] != 'fe80::53')
        observation['source']['address'] = 'fe80::abcd'
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / evidence.DEFAULT_REPORT.name
            path.write_text(json.dumps(altered))
            with self.assertRaisesRegex(ValueError, 'committed SHA-256 pin'):
                evidence.load_pinned_report(path)

    def test_rust_event_schema_cannot_omit_an_event(self):
        altered = copy.deepcopy(self.report)
        phase = next(run for run in altered['runs'] if run['name'] == 'rust-a')['phases'][0]
        phase['rust_initial_counters'].pop('source_selection_failure')
        phase['rust_final_counters'].pop('source_selection_failure')
        with self.assertRaisesRegex(ValueError, 'Rust initial counters differ'):
            evidence.validate_report(altered)

    def test_duplicate_server_interfaces_are_rejected(self):
        altered = copy.deepcopy(self.report)
        next(run for run in altered['runs'] if run['name'] == 'reference-a')['interfaces'] = [3, 3]
        with self.assertRaisesRegex(ValueError, 'server interfaces are not two distinct indices'):
            evidence.validate_report(altered)

    def test_current_source_report_is_exactly_pinned(self):
        evidence.load_pinned_report(evidence.CURRENT_REPORT)

    def test_each_paired_build_has_one_pinned_report(self):
        commits = [evidence.load_pinned_report(evidence.DEFAULT_REPORT.parent / name)['candidate']['commit']
                   for name in evidence.REPORT_DIGESTS]
        self.assertCountEqual(commits, [evidence.HISTORICAL_CANDIDATE_COMMIT, *evidence.PAIRED_BUILDS])

    def test_executable_cannot_move_between_same_profile_builds(self):
        altered = copy.deepcopy(self.requalified_report)
        altered['candidate']['commit'] = '40e09723fc9ec9ac4d648a8c5588492f22b73955'
        with self.assertRaisesRegex(ValueError, 'current Rust runtime or build identity'):
            evidence.validate_report(altered)

    def test_latest_source_report_binds_its_build_identity(self):
        altered = copy.deepcopy(self.requalified_report)
        altered['candidate']['build']['lockfile_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'current Rust runtime or build identity'):
            evidence.validate_report(altered)

    def test_current_rust_lockfile_and_toolchain_build_identity_is_fixed(self):
        altered = copy.deepcopy(self.current_report)
        altered['candidate']['build']['lockfile_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'current Rust runtime or build identity'):
            evidence.validate_report(altered)

    def test_current_capture_provenance_is_bound_to_both_harnesses_and_probe(self):
        altered = copy.deepcopy(self.current_report)
        altered['capture_provenance']['harnesses_sha256']['multi_interface_udp.py'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'current capture inputs are not bound'):
            evidence.validate_report(altered)

    def test_current_rust_executable_and_counter_schema_are_bound(self):
        altered = copy.deepcopy(self.current_report)
        run = next(run for run in altered['runs'] if run['name'] == 'rust-a')
        run['phases'][0]['daemon_executable_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'Rust event schema or executable identity differs'):
            evidence.validate_report(altered)
        altered = copy.deepcopy(self.current_report)
        run = next(run for run in altered['runs'] if run['name'] == 'rust-a')
        run['phases'][0]['rust_counter_event_keys'].remove('source_selection_failure')
        with self.assertRaisesRegex(ValueError, 'Rust event schema or executable identity differs'):
            evidence.validate_report(altered)

    def test_duplicate_dns_wire_pair_is_rejected(self):
        altered = copy.deepcopy(self.report)
        altered['dns_wire_pairs'][1] = copy.deepcopy(altered['dns_wire_pairs'][0])
        with self.assertRaisesRegex(ValueError, 'duplicate DNS wire pair'):
            evidence.validate_report(altered)

    def test_rust_counter_drift_is_rejected(self):
        altered = copy.deepcopy(self.report)
        phase = next(run for run in altered['runs'] if run['name'] == 'rust-a')['phases'][1]
        phase['rust_final_counters']['replied'] = 3
        with self.assertRaisesRegex(ValueError, 'Rust transport counters differ'):
            evidence.validate_report(altered)

    def test_wire_digest_drift_is_rejected(self):
        altered = copy.deepcopy(self.report)
        altered['reply_observations'][0]['reply_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'reported query or expected reply digest differs'):
            evidence.validate_report(altered)

    def test_scoped_destination_cannot_move_to_the_other_client_link(self):
        altered = copy.deepcopy(self.report)
        observation = next(row for row in altered['reply_observations']
                           if row['actor'] == 'rust' and row['family'] == 6)
        observation['destination'][3] = 999
        with self.assertRaisesRegex(ValueError, 'reported query destination differs'):
            evidence.validate_report(altered)

    def test_acceptance_cannot_be_inferred_from_capture(self):
        altered = copy.deepcopy(self.report)
        altered['status'] = 'accepted'
        with self.assertRaisesRegex(ValueError, 'leave review and acceptance open'):
            evidence.validate_report(altered)

    def test_reference_bind_parser_covers_ipv4_and_ipv6_log_shapes(self):
        with TemporaryDirectory() as temporary:
            logs = Path(temporary) / 'logs'
            logs.mkdir()
            (logs / 'server.log').write_text(
                '[2026-12-26 19:28:41 UTC] [192.0.2.1:54053] [UDP] DNS Server failed to bind.\n'
                '[2026-12-26 19:28:42 UTC] [[fe80::53]:54053] [UDP] DNS Server failed to bind.\n')
            self.assertEqual(evidence.reference_bind_failures(temporary),
                             ['192.0.2.1:54053', '[fe80::53]:54053'])


if __name__ == '__main__':
    unittest.main()
