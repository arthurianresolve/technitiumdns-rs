import copy
import json
import unittest

from compare import ROOT
from compare_resolver_multi_target_option_sharing import validate_reference


class MultiTargetOptionSharingReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = ROOT / "evidence/s05"
        cls.input_bytes = (root / "resolver-multi-target-option-sharing-inputs.json").read_bytes()
        cls.inputs = json.loads(cls.input_bytes)
        cls.report = json.loads((root / "resolver-multi-target-option-sharing-reference.json").read_bytes())

    def test_pinned_original_observation(self):
        validate_reference(self.report, self.inputs, self.input_bytes)

    def test_rejects_claim_that_original_forwarded_the_options(self):
        changed = copy.deepcopy(self.report)
        changed["trial"]["upstream_options_by_peer"] = [[["65001", "01"]], [["65002", "02"]]]
        with self.assertRaisesRegex(ValueError, "original identity differs"):
            validate_reference(changed, self.inputs, self.input_bytes)

    def test_rejects_second_original_worker(self):
        changed = copy.deepcopy(self.report)
        changed["trial"]["pending_workers_at_first_reply"] = 2
        changed["trial"]["peer_requests_before_release"] = [2, 2]
        with self.assertRaisesRegex(ValueError, "worker or peer counts differ"):
            validate_reference(changed, self.inputs, self.input_bytes)

    def test_rejects_option_leakage_to_either_peer(self):
        changed = copy.deepcopy(self.report)
        changed["trial"]["upstream_options_by_peer"][1] = [[[65002, "02"]]]
        with self.assertRaisesRegex(ValueError, "original identity differs"):
            validate_reference(changed, self.inputs, self.input_bytes)

    def test_rejects_changed_capture_source(self):
        changed = copy.deepcopy(self.report)
        changed["observer_source_sha256"]["tools/reference/ResolverViews/Program.cs"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "provenance differs"):
            validate_reference(changed, self.inputs, self.input_bytes)


if __name__ == "__main__":
    unittest.main()
