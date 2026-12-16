import copy
import json
import unittest

from compare import ROOT
from compare_resolver_multi_target import validate_report


class MultiTargetReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = ROOT / "evidence/s05"
        cls.inputs = json.loads((root / "resolver-multi-target-inputs.json").read_text())
        cls.report = json.loads((root / "resolver-multi-target-reference.json").read_text())

    def test_pinned_report(self):
        validate_report(self.report, self.inputs)

    def test_rejects_changed_winner(self):
        changed = copy.deepcopy(self.report)
        changed["trials"][1]["winner"] = 0
        with self.assertRaisesRegex(ValueError, "submitted trial differs"):
            validate_report(changed, self.inputs)

    def test_rejects_missing_trial(self):
        changed = copy.deepcopy(self.report)
        changed["trials"].pop()
        with self.assertRaisesRegex(ValueError, "trial count differs"):
            validate_report(changed, self.inputs)

    def test_rejects_changed_assembly(self):
        changed = copy.deepcopy(self.report)
        changed["provenance"]["assemblies"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "submitted provenance differs"):
            validate_report(changed, self.inputs)

    def test_rejects_missing_all_failure_diagnostic(self):
        changed = copy.deepcopy(self.report)
        changed["trials"][3]["ede"].pop()
        with self.assertRaisesRegex(ValueError, "all-failure report differs"):
            validate_report(changed, self.inputs)
