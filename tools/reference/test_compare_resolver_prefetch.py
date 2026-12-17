import copy
import json
import unittest

from compare import ROOT
from compare_resolver_prefetch import validate


class ResolverPrefetchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = ROOT / 'evidence/s05'
        cls.inputs = (folder / 'resolver-prefetch-inputs.json').read_bytes()
        cls.provenance = json.loads((folder / 'resolver-sharing-reference.json').read_bytes())['provenance']
        cls.report = json.loads((folder / 'resolver-prefetch-reference.json').read_bytes())

    def test_paired_reference(self):
        validate(self.report, self.inputs, self.provenance)

    def test_refresh_order_and_identity(self):
        for phase, field, wrong in (
            ('disabled', 'ttl', 10),
            ('ineligible', 'id', 24200),
            ('above_trigger', 'rcode', False),
            ('trigger', 'ttl', 0),
            ('pending', 'answer', '192.0.2.2'),
            ('replacement', 'answer', '192.0.2.1'),
        ):
            with self.subTest(phase=phase, field=field):
                changed = copy.deepcopy(self.report)
                changed['trial']['replies'][phase][field] = wrong
                with self.assertRaisesRegex(ValueError, 'unexpected prefetch reference reply'):
                    validate(changed, self.inputs, self.provenance)

    def test_single_refresh(self):
        for requests in (1, 3):
            with self.subTest(requests=requests):
                changed = copy.deepcopy(self.report)
                changed['trial']['peer_requests'] = requests
                with self.assertRaisesRegex(ValueError, 'peer count'):
                    validate(changed, self.inputs, self.provenance)
