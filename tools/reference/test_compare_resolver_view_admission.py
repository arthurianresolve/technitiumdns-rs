import copy
import json
import unittest

from compare import ROOT
from compare_resolver_view_admission import validate_report, validate_trial


class ResolverViewAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s05'
        cls.inputs = json.loads((evidence / 'resolver-view-admission-inputs.json').read_bytes())
        cls.report = json.loads((evidence / 'resolver-view-admission-reference.json').read_bytes())

    def test_paired_reference(self):
        validate_report(self.report, self.inputs)

    def test_capacity_route_and_cleanup_mutations(self):
        for field, wrong in (
            ('queue_at_capacity', 49),
            ('tasks_after_cancel', 50),
            ('queue_after_cancel', 49),
            ('cancel_had_no_reply', False),
            ('cancel_closed_before_deadline', False),
            ('quiet_peer0_after_cancel', 1),
            ('tasks_before_release', 50),
            ('overflow_had_no_reply', False),
            ('tasks_after_drain', 1),
            ('queue_after_drain', 1),
            ('overflow_query', {**self.report['trials'][0]['overflow_query'],
                                'id': self.inputs['first_id']}),
            ('retry_peer', {**self.report['trials'][0]['retry_peer'],
                            'peer': self.inputs['peers'][0]}),
        ):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.report['trials'][0])
                changed[field] = wrong
                with self.assertRaises(ValueError):
                    validate_trial(changed, self.inputs)

    def test_missing_loaded_assembly_rejected(self):
        changed = copy.deepcopy(self.report)
        changed['provenance']['assemblies'].pop()
        with self.assertRaisesRegex(ValueError, 'provenance or controls'):
            validate_report(changed, self.inputs)
