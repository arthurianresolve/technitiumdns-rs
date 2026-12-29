import unittest

import json
from pathlib import Path
import tempfile

from verify_q046_current import FOLDER, verify


class CurrentQ046VerificationTests(unittest.TestCase):
    def test_legacy_schema_cannot_omit_current_native_socket_obligations(self):
        comparison = json.loads((FOLDER / "candidate-resource-comparison.json").read_bytes())
        comparison["schema"] = "q046-resource-comparison-v3"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            folder = root / "evidence/material-improvements"
            folder.mkdir(parents=True)
            (folder / "candidate-resource-comparison.json").write_text(json.dumps(comparison))
            with self.assertRaisesRegex(ValueError, "requires native socket ownership"):
                verify(root=root)

    def test_committed_pair_replays_against_original_with_source_freshness(self):
        result = verify()
        self.assertEqual(result["field_mappings"], 13)
        self.assertEqual(result["candidate_captures"], 2)
        comparison = json.loads((FOLDER / "candidate-resource-comparison.json").read_bytes())
        self.assertEqual(
            result["candidate_controls_rejected"],
            len(comparison["negative_controls_rejected"]),
        )
        self.assertEqual(result["original_controls_rejected"], 14)
        self.assertEqual(result["independent_review"], "pending")


if __name__ == "__main__":
    unittest.main()
