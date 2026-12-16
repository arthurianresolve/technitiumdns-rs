import copy
import json
import unittest

from compare import ROOT
from compare_resolver_multi_target_sharing import validate_report


class MultiTargetSharingReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = ROOT / "evidence/s05"
        cls.input_bytes = (root / "resolver-multi-target-sharing-inputs.json").read_bytes()
        cls.inputs = json.loads(cls.input_bytes)
        cls.report = json.loads((root / "resolver-multi-target-sharing-reference.json").read_bytes())

    def test_pinned_report(self):
        validate_report(self.report, self.inputs, self.input_bytes)

    def test_rejects_changed_worker_count(self):
        changed = copy.deepcopy(self.report)
        changed["trials"][1]["pending_workers_at_first_reply"] = 1
        with self.assertRaisesRegex(ValueError, "submitted trial differs"):
            validate_report(changed, self.inputs, self.input_bytes)

    def test_rejects_claimed_warm_measurement_when_missing(self):
        changed = copy.deepcopy(self.report)
        changed["trials"][1]["peer_requests_after_release"] = [0, 0]
        with self.assertRaisesRegex(ValueError, "submitted trial differs"):
            validate_report(changed, self.inputs, self.input_bytes)

    def test_rejects_changed_assembly(self):
        changed = copy.deepcopy(self.report)
        changed["provenance"]["assemblies"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "submitted provenance differs"):
            validate_report(changed, self.inputs, self.input_bytes)
