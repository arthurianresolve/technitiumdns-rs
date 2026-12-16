import copy
import json
import unittest

from compare import ROOT
from compare_resolver_admission import validate_trial


class ResolverAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s05'
        cls.inputs = json.loads((evidence / 'resolver-admission-inputs.json').read_bytes())
        cls.report = json.loads((evidence / 'resolver-admission-reference.json').read_bytes())

    def test_paired_reference(self):
        self.assertEqual(len(self.report['trials']), 1)
        validate_trial(self.report['trials'][0], self.inputs)

    def test_admission_bound_and_recovery_observations(self):
        for section, field, wrong in (
            (None, 'tasks_at_capacity', 50),
            (None, 'queue_at_capacity', 49),
            (None, 'queue_before_release', 49),
            (None, 'queue_after_drain', 1),
            (None, 'tasks_after_drain', 1),
            (None, 'overflow_had_no_reply', False),
            (None, 'queue_filled_before_deadline', False),
            (None, 'quiet_peer_requests_at_capacity', 1),
            ('warm_at_capacity', 'answer', '192.0.2.1'),
            ('local_at_capacity', 'answer', '192.0.2.1'),
            ('duplicate', 'rcode', 0),
            ('tcp_duplicate', 'rcode', 0),
            ('retry', 'answer', '192.0.2.3'),
        ):
            with self.subTest(section=section, field=field):
                changed = copy.deepcopy(self.report['trials'][0])
                target = changed if section is None else changed[section]
                target[field] = wrong
                with self.assertRaisesRegex(ValueError, 'admission queue, client replies, peer work or recovery'):
                    validate_trial(changed, self.inputs)
