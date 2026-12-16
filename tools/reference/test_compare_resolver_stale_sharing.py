import copy
import json
import unittest

from compare import ROOT
from compare_resolver_stale_sharing import validate_trial


class ResolverStaleSharingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s05'
        cls.inputs = json.loads((evidence / 'resolver-stale-sharing-inputs.json').read_bytes())
        cls.report = json.loads((evidence / 'resolver-stale-sharing-reference.json').read_bytes())

    def test_paired_reference(self):
        self.assertEqual(len(self.report['trials']), 1)
        validate_trial(self.report['trials'][0], self.inputs)

    def test_each_stale_reply_and_refresh_state_is_required(self):
        for section, field, wrong in (
            ('first', 'id', 25102),
            ('second', 'ede', []),
            ('warm', 'records', []),
            (None, 'second_pending_at_first_stale', False),
            (None, 'worker_pending_after_both_stale', False),
            (None, 'peer_requests_before_release', 2),
        ):
            with self.subTest(section=section, field=field):
                changed = copy.deepcopy(self.report['trials'][0])
                target = changed if section is None else changed[section]
                target[field] = wrong
                with self.assertRaisesRegex(ValueError, 'stale-sharing result, peer count or worker state'):
                    validate_trial(changed, self.inputs)


class ResolverIneligibleStaleSharingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s05'
        cls.inputs = json.loads((evidence / 'resolver-stale-sharing-ineligible-inputs.json').read_bytes())
        cls.report = json.loads((evidence / 'resolver-stale-sharing-ineligible-reference.json').read_bytes())

    def test_paired_reference(self):
        self.assertEqual(len(self.report['trials']), 1)
        validate_trial(self.report['trials'][0], self.inputs)

    def test_pending_callers_and_fresh_answers_are_required(self):
        for section, field, wrong in (
            ('first', 'ede', [{'code': 3, 'text': 'stale-share.lab.example.com A IN'}]),
            ('second', 'records', []),
            (None, 'stale_eligible_before_refresh', True),
            (None, 'first_pending_after_wait', False),
            (None, 'second_pending_after_wait', False),
            (None, 'worker_pending_before_release', False),
        ):
            with self.subTest(section=section, field=field):
                changed = copy.deepcopy(self.report['trials'][0])
                target = changed if section is None else changed[section]
                target[field] = wrong
                with self.assertRaisesRegex(ValueError, 'stale-sharing result, peer count or worker state'):
                    validate_trial(changed, self.inputs)
