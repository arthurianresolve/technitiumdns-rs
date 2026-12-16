import copy
import json
import unittest

from compare import ROOT
from compare_resolver_disconnect import validate_trial


class ResolverDisconnectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s05'
        cls.inputs = json.loads((evidence / 'resolver-disconnect-inputs.json').read_bytes())
        cls.report = json.loads((evidence / 'resolver-disconnect-reference.json').read_bytes())

    def test_paired_reference(self):
        self.assertEqual(len(self.report['trials']), 1)
        validate_trial(self.report['trials'][0], self.inputs)

    def test_disconnect_worker_and_warm_observations(self):
        for section, field, wrong in (
            ('tcp_query', 'id', 24000),
            ('peer', 'source', '127.0.0.2'),
            ('warm', 'answer', '192.0.2.1'),
            (None, 'worker_observed_after_client_timeout', False),
            (None, 'worker_pending_after_disconnect', False),
            (None, 'peer_requests_after_release', 1),
        ):
            with self.subTest(section=section, field=field):
                changed = copy.deepcopy(self.report['trials'][0])
                target = changed if section is None else changed[section]
                target[field] = wrong
                with self.assertRaisesRegex(ValueError, 'disconnected-work result, peer count or worker state'):
                    validate_trial(changed, self.inputs)


class ResolverSharedDisconnectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s05'
        cls.inputs = json.loads((evidence / 'resolver-shared-disconnect-inputs.json').read_bytes())
        cls.report = json.loads((evidence / 'resolver-shared-disconnect-reference.json').read_bytes())

    def test_paired_reference(self):
        self.assertEqual(len(self.report['trials']), 1)
        validate_trial(self.report['trials'][0], self.inputs)

    def test_surviving_caller_and_worker_are_required(self):
        for section, field, wrong in (
            ('survivor', 'id', 43012),
            ('survivor', 'answer', '192.0.2.84'),
            (None, 'survivor_pending_after_disconnect', False),
            (None, 'worker_pending_after_disconnect', False),
            (None, 'peer_requests_after_release', 1),
        ):
            with self.subTest(section=section, field=field):
                changed = copy.deepcopy(self.report['trials'][0])
                target = changed if section is None else changed[section]
                target[field] = wrong
                with self.assertRaisesRegex(ValueError, 'shared-disconnect result, peer count or worker state'):
                    validate_trial(changed, self.inputs)
