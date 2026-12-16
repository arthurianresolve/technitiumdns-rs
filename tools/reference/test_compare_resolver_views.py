import copy
import json
import unittest

from compare import ROOT
from compare_resolver_views import validate_candidate, validate_report


class ResolverViewEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s05'
        cls.inputs = json.loads((evidence / 'resolver-views-inputs.json').read_text())
        cls.reference = json.loads((evidence / 'resolver-views-reference.json').read_text())
        cls.candidate = json.loads((evidence / 'resolver-spike-forwarding-views.json').read_text())

    def test_pinned_reference_and_candidate_pass(self):
        validate_report(self.reference, self.inputs)
        validate_candidate(self.candidate, self.reference['trials'], self.inputs)

    def test_rejects_swapped_peer_with_equal_answers(self):
        changed = copy.deepcopy(self.candidate)
        changed['views'][0]['cold'][0][0]['peer'] = '127.0.0.12'
        with self.assertRaisesRegex(ValueError, 'cold request reached the wrong peer'):
            validate_candidate(changed, self.reference['trials'], self.inputs)

    def test_rejects_invented_warm_request(self):
        changed = copy.deepcopy(self.candidate)
        changed['views'][0]['warm_peer_requests'] = 1
        with self.assertRaisesRegex(ValueError, 'warm peer activity differs'):
            validate_candidate(changed, self.reference['trials'], self.inputs)

    def test_warm_count_tracks_each_allowed_cache_outcome(self):
        for missing in (None, 0, 1):
            with self.subTest(missing=missing):
                changed = copy.deepcopy(self.reference)
                trial = changed['trials'][0]
                trial['cold_cache_missing_view_by_capture'][0] = missing
                warm = trial['warm_peer_requests_by_capture']
                warm[0] = int(missing is not None)
                validate_report(changed, self.inputs)
                warm[0] = 1 - warm[0]
                with self.assertRaisesRegex(ValueError, 'cache variation differs'):
                    validate_report(changed, self.inputs)
