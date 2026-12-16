import copy
import json
import unittest

from compare import ROOT
from compare_resolver_signed_stale import validate_candidate


class SignedStaleCandidateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s05'
        cls.inputs = json.loads((evidence / 'resolver-signed-stale-inputs.json').read_text())
        cls.reference = json.loads((evidence / 'resolver-signed-stale-reference.json').read_text())['trials']
        cls.candidate = json.loads((evidence / 'resolver-spike-signed-stale.json').read_text())

    def test_pinned_candidate_passes(self):
        validate_candidate(self.candidate, self.reference, self.inputs)

    def test_rejects_lost_authentication(self):
        changed = copy.deepcopy(self.candidate)
        changed['trials'][0]['replies'][1]['ad'] = False
        with self.assertRaisesRegex(ValueError, 'candidate signed replies differ'):
            validate_candidate(changed, self.reference, self.inputs)

    def test_rejects_expired_signature_served_as_stale(self):
        changed = copy.deepcopy(self.candidate)
        changed['expiry_control']['replies'][1] = changed['trials'][0]['replies'][1]
        with self.assertRaisesRegex(ValueError, 'candidate signed replies differ'):
            validate_candidate(changed, self.reference, self.inputs)

    def test_rejects_missing_warm_peer_observation(self):
        changed = copy.deepcopy(self.candidate)
        changed['trials'][0]['warm_peer_queries'] = 1
        with self.assertRaisesRegex(ValueError, 'candidate signed reply lacks its observed peer activity'):
            validate_candidate(changed, self.reference, self.inputs)
