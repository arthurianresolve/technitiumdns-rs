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

    def test_rejects_altered_question_and_incomplete_delegation(self):
        for index, patch in ((0, {'cd': True}), (1, {'name': 'other.example.com.'}), (-1, {'type': 1})):
            with self.subTest(index=index):
                changed = copy.deepcopy(self.candidate)
                changed['trials'][0]['peer'][index].update(patch)
                with self.assertRaisesRegex(ValueError, 'peer activity'):
                    validate_candidate(changed, self.reference, self.inputs)
        changed = copy.deepcopy(self.candidate)
        trial = changed['trials'][0]
        trial['peer'] = [trial['peer'][0], trial['peer'][trial['prime_peer_queries']]]
        trial.update(prime_peer_queries=1, refresh_peer_queries=1)
        with self.assertRaisesRegex(ValueError, 'peer activity'):
            validate_candidate(changed, self.reference, self.inputs)

    def test_rejects_premature_expiry_even_with_consistent_deadlines(self):
        changed = copy.deepcopy(self.candidate)
        row = changed['expiry_control']
        row['cache_age_at_refresh'] = 2
        expiry = 2 + self.inputs['replacement_ttl']
        row['published'].update(expires_at=expiry, stale_until=expiry + self.inputs['stale_window'])
        with self.assertRaisesRegex(ValueError, 'cache age'):
            validate_candidate(changed, self.reference, self.inputs)
