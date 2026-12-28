"""Rejection controls for Q021 socket qualification."""

import unittest
from copy import deepcopy

from compare_udp_boundaries import compare, fixtures, observations, sources


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.runs = [[], [], []]
        for name, tcp, rust, original in fixtures():
            for rows, udp in zip(self.runs, (original, original, rust), strict=True):
                rows.append(dict(boundary=name, udp_hex=udp.hex(), tcp_hex=tcp.hex()))

    def test_exact_matrix(self):
        self.assertEqual(compare(self.runs)['exact_tcp'], 109)

    def test_retained_fuzzer_fixture_is_source_bound_when_available(self):
        fixture = 'fuzz/udp-response-budget-regressions.tsv'
        legacy = sources('32c54850f895853cfb0eb3c15c54a74017d6d552', current=False)
        current = sources('f5f749d87b92cd396fca49523c0bb781370d3c16', current=False,
                          include_regressions=True)
        self.assertNotIn(fixture, legacy)
        self.assertIn(fixture, current)

    def test_missing_duplicate_and_reordered_cases(self):
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            observations(self.runs[1][:-1])
        for replace in (True, False):
            rows = deepcopy(self.runs)
            rows[0][0] = rows[0][1] if replace else rows[0].pop()
            with self.assertRaisesRegex(ValueError, 'unexpected order'):
                compare(rows)

    def test_loss_of_tcp_data_or_ttl_on_either_original_or_candidate(self):
        for run in range(3):
            for name, offset in [('compressed-a', -7), ('soa-marker-ede-513', -1),
                                 ('service-65-essential-513', 49), ('nxdomain-ede-513', 39)]:
                rows = deepcopy(self.runs)
                row = next(r for r in rows[run] if r['boundary'] == name)
                wire = bytearray.fromhex(row['tcp_hex'])
                wire[offset] ^= 1
                row['tcp_hex'] = wire.hex()
                with self.assertRaisesRegex(ValueError, 'incomplete TCP'):
                    compare(rows)

    def test_overrun_hidden_difference_and_false_tc(self):
        for name, field in [('txt-None-1232-513', 'tcp_hex'), ('service-15-after-ede-511', 'udp_hex'),
                            ('compressed-retry-512', 'udp_hex')]:
            rows = deepcopy(self.runs)
            index = next(i for i, row in enumerate(rows[2]) if row['boundary'] == name)
            rows[2][index]['udp_hex'] = rows[0][index][field]
            with self.assertRaisesRegex(ValueError, 'unexpected UDP'):
                compare(rows)
        rows = deepcopy(self.runs)
        packet = bytearray.fromhex(rows[1][0]['udp_hex'])
        packet[2] ^= 2
        rows[1][0]['udp_hex'] = packet.hex()
        with self.assertRaisesRegex(ValueError, 'unexpected UDP'):
            compare(rows)
