import copy
import json
import unittest

from compare import ROOT
from compare_resolver_iterative import validate_trials, verify_report


class IterativeReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = ROOT / 'evidence/s05'
        cls.raw = (folder / 'resolver-iterative-inputs.json').read_bytes()
        cls.inputs = json.loads(cls.raw)
        cls.report = json.loads((folder / 'resolver-iterative-reference.json').read_bytes())
        cls.provenance = json.loads((folder / 'resolver-validation-reference.json').read_bytes())['provenance']

    def test_independent_inputs_and_provenance(self):
        verify_report(self.report, self.raw, self.provenance)
        for key in ('input_sha256', 'controls_rejected', 'provenance'):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'provenance'):
                verify_report(dict(self.report, **{key: None}), self.raw, self.provenance)

    def test_all_authorities_and_modes(self):
        for index, row in enumerate(self.report['trials']):
            for i, peer in enumerate(row['peer']):
                for key in peer:
                    with self.subTest(index=index, peer=i, key=key):
                        trials = copy.deepcopy(self.report['trials'])
                        del trials[index]['peer'][i][key]
                        with self.assertRaisesRegex(ValueError, 'peer question'):
                            validate_trials(trials, self.inputs)

    def test_validation_controls(self):
        for index, phase, patch in (
            (0, 0, dict(ad=1)), (0, 0, dict(rcode=2)), (0, 1, dict(peer_queries=10)),
            (2, 0, dict(ede=self.report['trials'][4]['replies'][0]['ede'])),
            (4, 2, dict(ad=True)), (4, 2, dict(signatures=[])), (6, 1, dict(ad=True)),
            (1, 0, dict(ede=[dict(code=33, text='')])),
        ):
            with self.subTest(index=index, phase=phase):
                trials = copy.deepcopy(self.report['trials'])
                trials[index]['replies'][phase].update(patch)
                with self.assertRaisesRegex(ValueError, 'iterative result'):
                    validate_trials(trials, self.inputs)
