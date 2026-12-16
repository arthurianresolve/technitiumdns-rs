import copy
import json
import unittest

from compare import ROOT
from compare_policy_check_time import validate_report


class CheckTimeReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s04'
        cls.inputs = json.loads((evidence / 'list-refresh-inputs.json').read_text())
        cls.frozen = json.loads((evidence / 'list-refresh-reference.json').read_text())
        cls.report = json.loads((evidence / 'list-check-time-observations.json').read_text())

    def test_submitted_windows(self):
        validate_report(self.report, self.inputs, self.frozen)

    def test_missing_event_cannot_be_reported_as_zero(self):
        changed = copy.deepcopy(self.report)
        changed['http'].pop()
        with self.assertRaisesRegex(ValueError, 'stage or feed event set differs'):
            validate_report(changed, self.inputs, self.frozen)

    def test_aggregate_clock_stays_in_its_action_window(self):
        changed = copy.deepcopy(self.report)
        stage = next(row for row in changed['stages'] if row['backend'] == 'core' and row['stage'] == 'updated')
        stage['aggregate_clock_after_start_100ns_by_capture'][0] = stage['action_duration_100ns_by_capture'][0] + 1
        with self.assertRaisesRegex(ValueError, 'bound or clock position differs'):
            validate_report(changed, self.inputs, self.frozen)

    def test_timing_shift_and_false_quiet_window(self):
        changed = copy.deepcopy(self.report)
        changed['http'][0]['timing_by_capture'][0]['received_after_start_100ns'] += 10_000
        with self.assertRaisesRegex(ValueError, 'timing disagrees'):
            validate_report(changed, self.inputs, self.frozen)
        changed = copy.deepcopy(self.report)
        changed['stages'][0]['observed_quiet_100ns_by_capture'][0] = 0
        with self.assertRaisesRegex(ValueError, 'bound or clock position differs'):
            validate_report(changed, self.inputs, self.frozen)

    def test_reused_process_cannot_prove_independence(self):
        changed = copy.deepcopy(self.report)
        changed['reference_processes'][1][0] = changed['reference_processes'][0][0]
        with self.assertRaisesRegex(ValueError, 'processes are not independent'):
            validate_report(changed, self.inputs, self.frozen)
