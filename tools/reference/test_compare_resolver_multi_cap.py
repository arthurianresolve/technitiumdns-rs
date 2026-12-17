import copy
import json
import unittest

from compare import ROOT
from compare_resolver_multi_cap import validate_reference


class MultiCapReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = ROOT / 'evidence/s05'
        cls.inputs = json.loads((root / 'resolver-multi-cap-inputs.json').read_text())
        cls.report = json.loads((root / 'resolver-multi-cap-reference.json').read_text())

    def test_pinned_report(self):
        validate_reference(self.report, self.inputs)

    def test_rejects_missing_peer(self):
        changed = copy.deepcopy(self.report)
        changed['trials'][1]['observed_peer_queries_before_reply'] = 64
        with self.assertRaisesRegex(ValueError, 'submitted trials differ'):
            validate_reference(changed, self.inputs)

    def test_rejects_changed_assembly(self):
        changed = copy.deepcopy(self.report)
        changed['provenance']['assemblies'][0]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'submitted provenance differs'):
            validate_reference(changed, self.inputs)

    def test_rejects_missing_control(self):
        changed = copy.deepcopy(self.report)
        changed['controls_rejected'].pop()
        with self.assertRaisesRegex(ValueError, 'submitted controls differ'):
            validate_reference(changed, self.inputs)
