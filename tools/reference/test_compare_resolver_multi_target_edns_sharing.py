import copy
import json
import unittest

from compare import ROOT
from compare_resolver_multi_target_edns_sharing import validate_reference


class MultiTargetEdnsSharingReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = ROOT / 'evidence/s05'
        cls.input_bytes = (root / 'resolver-multi-target-edns-sharing-inputs.json').read_bytes()
        cls.inputs = json.loads(cls.input_bytes)
        cls.report = json.loads((root / 'resolver-multi-target-edns-sharing-reference.json').read_bytes())

    def test_pinned_report(self):
        validate_reference(self.report, self.inputs, self.input_bytes)

    def test_rejects_second_worker(self):
        changed = copy.deepcopy(self.report)
        changed['trials'][0]['pending_workers_at_first_reply'] = 2
        with self.assertRaisesRegex(ValueError, 'submitted trial differs'):
            validate_reference(changed, self.inputs, self.input_bytes)

    def test_rejects_changed_upstream_payload(self):
        changed = copy.deepcopy(self.report)
        changed['trials'][0]['upstream_payload'] = 1400
        with self.assertRaisesRegex(ValueError, 'submitted trial differs'):
            validate_reference(changed, self.inputs, self.input_bytes)

    def test_rejects_changed_assembly(self):
        changed = copy.deepcopy(self.report)
        changed['provenance']['assemblies'][0]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'submitted provenance differs'):
            validate_reference(changed, self.inputs, self.input_bytes)
