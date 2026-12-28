import unittest

from verify_q046_current import verify


class CurrentQ046VerificationTests(unittest.TestCase):
    def test_committed_pair_replays_against_original_with_source_freshness(self):
        result = verify()
        self.assertEqual(result["field_mappings"], 13)
        self.assertEqual(result["candidate_captures"], 2)
        self.assertEqual(result["candidate_controls_rejected"], 25)
        self.assertEqual(result["original_controls_rejected"], 14)
        self.assertEqual(result["independent_review"], "pending")


if __name__ == "__main__":
    unittest.main()
