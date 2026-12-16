import copy
import json
import unittest

from compare import ROOT
from compare_resolver_validation import validate_trials


class ValidationEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = ROOT / 'evidence/s05'
        cls.inputs = json.loads((folder / 'resolver-validation-inputs.json').read_text())
        cls.trials = json.loads((folder / 'resolver-validation-reference.json').read_text())['trials']

    def test_complete_replies_required_in_every_phase(self):
        validate_trials(self.trials, self.inputs)
        for index, trial in enumerate(self.trials):
            for phase in range(len(trial['replies'])):
                for key in ('ad', 'rcode', 'answers', 'addresses', 'signatures', 'ede'):
                    with self.subTest(trial=index, phase=phase, field=key):
                        changed = copy.deepcopy(self.trials)
                        del changed[index]['replies'][phase][key]
                        with self.assertRaisesRegex(ValueError, 'validation verdict'):
                            validate_trials(changed, self.inputs)

    def test_rejects_reversed_result_and_wrong_error(self):
        for index, phase, patch in (
            (1, 0, self.trials[0]['replies'][0]),
            (1, 1, {'ede': self.trials[2]['replies'][1]['ede']}),
            (2, 2, {'ede': self.trials[1]['replies'][2]['ede']}),
            (0, 0, {'ad': 1}),
            (3, 1, {'addresses': ['192.0.2.2']}),
            (4, 2, {'ede': []}),
        ):
            with self.subTest(trial=index, phase=phase):
                changed = copy.deepcopy(self.trials)
                changed[index]['replies'][phase].update(patch)
                with self.assertRaisesRegex(ValueError, 'validation verdict'):
                    validate_trials(changed, self.inputs)
