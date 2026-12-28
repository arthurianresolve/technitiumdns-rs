"""Candidate/source identity controls for the Q046 paired comparator."""

import unittest

from compare_q046_resource_reporting import EvidenceError, paired_candidate_source_commit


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


if __name__ == "__main__":
    unittest.main()
