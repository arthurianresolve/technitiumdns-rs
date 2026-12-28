import copy
import unittest

import check_warm_cache_transports as gate


class WarmCacheTransportTests(unittest.TestCase):
    def report(self):
        candidate = "a" * 40
        binary = "b" * 64
        harness = "c" * 64
        peers = {view: {name: 1 for name in gate.NAMES} for view in gate.CLIENT_ADDRESSES}
        rows = []
        identifier = 1
        for transport in gate.TRANSPORTS:
            for view in gate.CLIENT_ADDRESSES:
                for name in gate.NAMES:
                    samples = []
                    for index in range(2):
                        query_id = 0 if transport == "doq" else identifier
                        if transport != "doq":
                            identifier += 1
                        samples.append(dict(sample_index=index, query_id=query_id, elapsed_ns=100 + index,
                                            remaining_ttl=60, view=view, transport=transport,
                                            binary_sha256=binary, peer_before=copy.deepcopy(peers),
                                            peer_after=copy.deepcopy(peers)))
                    rows.append(dict(name=name, warm_queries=2, elapsed_ns=201, view=view,
                                     transport=transport, binary_sha256=binary,
                                     peer_before=copy.deepcopy(peers), peer_after=copy.deepcopy(peers),
                                     samples=samples))
        return dict(schema=1, case="S15-IO-001", candidate_commit=candidate,
                    binary_sha256=binary, harness_sha256=harness, certificate_sha256="d" * 64,
                    transports=list(gate.TRANSPORTS), views=list(gate.CLIENT_ADDRESSES), rows=rows), candidate, binary, harness

    def test_complete_two_view_transport_report_passes(self):
        report, candidate, binary, harness = self.report()
        self.assertEqual(gate.validate_report(report, candidate_commit=candidate,
                                              binary_sha256=binary, harness_sha256=harness), 16)

    def test_missing_transport_view_answer_row_fails(self):
        report, candidate, binary, harness = self.report()
        report["rows"].pop()
        with self.assertRaisesRegex(ValueError, "row inventory"):
            gate.validate_report(report, candidate_commit=candidate,
                                 binary_sha256=binary, harness_sha256=harness)

    def test_per_sample_peer_change_fails(self):
        report, candidate, binary, harness = self.report()
        report["rows"][0]["samples"][1]["peer_after"]["view-a"][gate.POSITIVE] += 1
        with self.assertRaisesRegex(ValueError, "peer changed during a sample"):
            gate.validate_report(report, candidate_commit=candidate,
                                 binary_sha256=binary, harness_sha256=harness)

    def test_doq_requires_zero_query_id(self):
        report, candidate, binary, harness = self.report()
        row = next(row for row in report["rows"] if row["transport"] == "doq")
        row["samples"][0]["query_id"] = 1
        with self.assertRaisesRegex(ValueError, "DoQ query ID must be zero"):
            gate.validate_report(report, candidate_commit=candidate,
                                 binary_sha256=binary, harness_sha256=harness)

    def test_candidate_or_harness_identity_mutation_fails(self):
        report, candidate, binary, harness = self.report()
        with self.assertRaisesRegex(ValueError, "report identity"):
            gate.validate_report(report, candidate_commit="e" * 40,
                                 binary_sha256=binary, harness_sha256=harness)


if __name__ == "__main__":
    unittest.main()
