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

    def test_submitted_report_passes(self):
        evidence.validate_report(self.report)

    def test_alternate_reference_source_must_reconcile_with_summary(self):
        altered = copy.deepcopy(self.report)
        observation = next(row for row in altered['reply_observations']
                           if row['actor'] == 'reference' and row['family'] == 6 and
                           row['source']['address'] != 'fe80::53')
        observation['source']['address'] = 'fe80::53'
        with self.assertRaisesRegex(ValueError, 'summary reference_ipv6_source_address_fe80_53'):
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
