import copy
import json
import unittest

from compare import ROOT
from compare_resolver_admission import validate


class AdmissionTests(unittest.TestCase):
    def test_capacity_and_cleanup_are_independent_of_replies(self):
        folder = ROOT / 'evidence/s05'
        original = json.loads((folder / 'resolver-admission-reference.json').read_bytes())
        raw = (folder / 'resolver-admission-inputs.json').read_bytes()
        provenance = json.loads((folder / 'resolver-sharing-reference.json').read_bytes())['provenance']
        validate(original, raw, provenance)
        for key, value in (('queued', 49), ('remaining', 1), ('completed', 49), ('dropped', False),
                           ('remaining', False), ('peer', original['trial']['peer'][:2])):
            with self.subTest(field=key, value=value):
                changed = copy.deepcopy(original)
                changed['trial'][key] = value
                with self.assertRaisesRegex(ValueError, 'admission outcome or cleanup'):
                    validate(changed, raw, provenance)
