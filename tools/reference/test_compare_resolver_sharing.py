import copy
import json
import unittest

from compare import ROOT
from compare_resolver_sharing import validate_trial


class ResolverSharingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s05'
        cls.inputs = json.loads((evidence / 'resolver-sharing-inputs.json').read_bytes())
        cls.report = json.loads((evidence / 'resolver-sharing-reference.json').read_bytes())

    def test_paired_reference(self):
        self.assertEqual(len(self.report['trials']), 1)
        validate_trial(self.report['trials'][0], self.inputs)

    def test_timeout_worker_and_warm_observations_are_independent(self):
        for section, field, wrong in (
            ('first', 'rcode', 0),
            ('second', 'answer', '192.0.2.1'),
            ('warm', 'ttl', 0),
            (None, 'worker_pending_at_first_reply', False),
            (None, 'peer_requests_after_release', 1),
        ):
            with self.subTest(section=section, field=field):
                changed = copy.deepcopy(self.report['trials'][0])
                target = changed if section is None else changed[section]
                target[field] = wrong
                with self.assertRaisesRegex(ValueError, 'shared-work result, peer count or worker state'):
                    validate_trial(changed, self.inputs)


class ResolverAllExpiredTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s05'
        cls.inputs = json.loads((evidence / 'resolver-all-expired-inputs.json').read_bytes())
        cls.report = json.loads((evidence / 'resolver-all-expired-reference.json').read_bytes())

    def test_paired_reference(self):
        self.assertEqual(len(self.report['trials']), 1)
        validate_trial(self.report['trials'][0], self.inputs)

    def test_second_timeout_and_surviving_worker_are_required(self):
        for section, field, wrong in (
            ('second', 'rcode', 0),
            (None, 'worker_pending_after_both_replies', False),
            (None, 'peer_requests_after_release', 1),
        ):
            with self.subTest(section=section, field=field):
                changed = copy.deepcopy(self.report['trials'][0])
                target = changed if section is None else changed[section]
                target[field] = wrong
                with self.assertRaisesRegex(ValueError, 'shared-work result, peer count or worker state'):
                    validate_trial(changed, self.inputs)


class ResolverAllExpiredRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s05'
        cls.inputs = json.loads((evidence / 'resolver-all-expired-recovery-inputs.json').read_bytes())
        cls.report = json.loads((evidence / 'resolver-all-expired-recovery-reference.json').read_bytes())

    def test_paired_reference(self):
        self.assertEqual(len(self.report['trials']), 1)
        validate_trial(self.report['trials'][0], self.inputs)

    def test_cleanup_and_fresh_peer_are_required(self):
        for section, field, wrong in (
            (None, 'worker_released_after_reply', False),
            (None, 'fresh_peer_requests', 0),
            ('fresh', 'answer', '192.0.2.4'),
            ('fresh_peer', 'answer', '192.0.2.4'),
        ):
            with self.subTest(section=section, field=field):
                changed = copy.deepcopy(self.report['trials'][0])
                target = changed if section is None else changed[section]
                target[field] = wrong
                with self.assertRaisesRegex(ValueError, 'shared-work result, peer count or worker state'):
                    validate_trial(changed, self.inputs)
