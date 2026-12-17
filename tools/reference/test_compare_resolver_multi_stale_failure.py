import copy
import json
import unittest

from compare import ROOT
from compare_resolver_multi_stale_failure import validate_reference


class MultiStaleFailureReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = ROOT / 'evidence/s05'
        cls.inputs = json.loads((root / 'resolver-multi-stale-failure-inputs.json').read_text())
        cls.report = json.loads((root / 'resolver-multi-stale-failure-reference.json').read_text())

    def test_pinned_report(self):
        validate_reference(self.report, self.inputs)

    def test_rejects_changed_early_stale_ttl(self):
        changed = copy.deepcopy(self.report)
        changed['trials'][0]['stale_ttl'] = 30
        with self.assertRaisesRegex(ValueError, 'submitted trials differ'):
            validate_reference(changed, self.inputs)

    def test_rejects_warm_peer_activity(self):
        changed = copy.deepcopy(self.report)
        changed['trials'][0]['warm_peer_queries'] = 1
        with self.assertRaisesRegex(ValueError, 'submitted trials differ'):
            validate_reference(changed, self.inputs)

    def test_rejects_changed_assembly(self):
        changed = copy.deepcopy(self.report)
        changed['provenance']['assemblies'][0]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'submitted provenance differs'):
            validate_reference(changed, self.inputs)
