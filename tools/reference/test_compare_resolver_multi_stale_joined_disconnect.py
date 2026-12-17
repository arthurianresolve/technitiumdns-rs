import copy
import json
import unittest

from compare import ROOT
from compare_resolver_multi_stale_joined_disconnect import validate_reference


class MultiStaleJoinedDisconnectReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = ROOT / 'evidence/s05'
        cls.inputs = json.loads((root / 'resolver-multi-stale-joined-disconnect-inputs.json').read_text())
        cls.report = json.loads((root / 'resolver-multi-stale-joined-disconnect-reference.json').read_text())

    def test_pinned_report(self):
        validate_reference(self.report, self.inputs)

    def test_rejects_lost_worker(self):
        changed = copy.deepcopy(self.report)
        changed['trials'][0]['worker_pending_after_stale'] = False
        with self.assertRaisesRegex(ValueError, 'submitted trial differs'):
            validate_reference(changed, self.inputs)

    def test_rejects_changed_warm_answer(self):
        changed = copy.deepcopy(self.report)
        changed['trials'][0]['warm_address'] = '192.0.2.11'
        with self.assertRaisesRegex(ValueError, 'submitted trial differs'):
            validate_reference(changed, self.inputs)

    def test_rejects_changed_assembly(self):
        changed = copy.deepcopy(self.report)
        changed['provenance']['assemblies'][0]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'submitted provenance differs'):
            validate_reference(changed, self.inputs)
