import copy
import json
import unittest

from compare import ROOT
from compare_resolver_ecs_chronological import validate_reference


class ResolverEcsChronologicalReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = ROOT / 'evidence/s05'
        cls.input_bytes = (root / 'resolver-ecs-chronological-inputs.json').read_bytes()
        cls.inputs = json.loads(cls.input_bytes)
        cls.report = json.loads((root / 'resolver-ecs-chronological-reference.json').read_bytes())

    def test_pinned_report(self):
        validate_reference(self.report, self.inputs, self.input_bytes)

    def test_rejects_changed_zero_warm_answer(self):
        changed = copy.deepcopy(self.report)
        changed['trials'][0]['client_addresses'][2] = '192.0.2.20'
        with self.assertRaisesRegex(ValueError, 'submitted trial differs'):
            validate_reference(changed, self.inputs, self.input_bytes)

    def test_rejects_changed_client_query(self):
        changed = copy.deepcopy(self.report)
        changed['trials'][0]['client_queries'][0] = '00' + changed['trials'][0]['client_queries'][0][2:]
        with self.assertRaisesRegex(ValueError, 'submitted trial differs'):
            validate_reference(changed, self.inputs, self.input_bytes)

    def test_rejects_removed_cache_entry(self):
        changed = copy.deepcopy(self.report)
        changed['trials'][0]['retained_cache'][1].pop()
        with self.assertRaisesRegex(ValueError, 'submitted trial differs'):
            validate_reference(changed, self.inputs, self.input_bytes)

    def test_rejects_changed_assembly(self):
        changed = copy.deepcopy(self.report)
        changed['provenance']['assemblies'][0]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'loaded assembly digest differs'):
            validate_reference(changed, self.inputs, self.input_bytes)
