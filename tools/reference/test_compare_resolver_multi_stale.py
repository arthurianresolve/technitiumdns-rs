import copy
import json
import unittest

from compare import ROOT
from compare_resolver_multi_stale import validate_reference


class MultiStaleReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = ROOT / 'evidence/s05'
        cls.inputs = json.loads((root / 'resolver-multi-stale-inputs.json').read_text())
        cls.report = json.loads((root / 'resolver-multi-stale-reference.json').read_text())

    def test_pinned_report(self):
        validate_reference(self.report, self.inputs)

    def test_rejects_lost_stale_ede(self):
        changed = copy.deepcopy(self.report)
        changed['trials'][0]['stale_ede'] = 0
        with self.assertRaisesRegex(ValueError, 'submitted trials differ'):
            validate_reference(changed, self.inputs)

    def test_rejects_wrong_published_winner(self):
        changed = copy.deepcopy(self.report)
        changed['trials'][1]['warm_address'] = '192.0.2.21'
        with self.assertRaisesRegex(ValueError, 'submitted trials differ'):
            validate_reference(changed, self.inputs)

    def test_rejects_changed_assembly(self):
        changed = copy.deepcopy(self.report)
        changed['provenance']['assemblies'][0]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'submitted provenance differs'):
            validate_reference(changed, self.inputs)
