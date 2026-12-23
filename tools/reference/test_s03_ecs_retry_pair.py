"""Bind the skipped retry operand to independently verified ECS-bearing requests."""

import copy
import json
import unittest
from unittest.mock import patch

import s03_shared_pairs as pairs
from verify_current_transport import ROOT
from verify_s03_matrix import slots


def read(name):
    return json.loads((ROOT/f'evidence/s03/current/{name}.json').read_bytes())


class EcsRetryCompletionControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = read('deadlines')
        cls.known = slots(read('shared-inventory'))
        cls.measurements = read('shared-measurements')

    def test_pair_has_two_actual_trials_and_fixed_ecs_presence(self):
        pairs.validate_ecs_retry_completion(ROOT, self.report)
        definition, = [row for row in pairs.COMPOUNDS if row[0] == '293.1']
        pair = pairs.compound_pair(self.known, self.measurements, {'deadlines': self.report}, definition)
        for endpoint, trace, completion in zip(pair['endpoints'], ('F-', 'TT'), ('FT', 'TT'), strict=True):
            self.assertEqual(len(endpoint['observations']), 2)
            for observation in endpoint['observations']:
                self.assertEqual(observation['states'], trace)
                self.assertEqual(observation['logical_completion'], completion)
                self.assertEqual(observation['invocation'], 'sole function entry')

    def test_each_case_and_trial_requires_the_recorded_ecs_bearing_peer_work(self):
        for trial in range(2):
            for case in ('tcp/ready', 'udp/expired'):
                report = copy.deepcopy(self.report)
                report['trials'][trial][case]['outcome']['requests'] = ['udp/plain']
                with self.subTest(trial=trial, case=case), self.assertRaisesRegex(ValueError, 'packet or peer work'):
                    pairs.validate_ecs_retry_completion(ROOT, report)

    def test_changed_client_reply_and_capture_inputs_fail(self):
        for mutation in ('reply', 'inputs'):
            report = copy.deepcopy(self.report)
            if mutation == 'reply':
                report['trials'][1]['tcp/ready']['outcome']['reply'] = '0000'
            else:
                report['inputs']['tools/decision-coverage/s03_deadlines.py'] = '0'*64
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'completion'):
                pairs.validate_ecs_retry_completion(ROOT, report)

    def test_missing_trial_does_not_supply_a_completion(self):
        report = copy.deepcopy(self.report)
        report['trials'].pop()
        with self.assertRaisesRegex(ValueError, 'trials changed'):
            pairs.validate_ecs_retry_completion(ROOT, report)

    def test_absent_or_differently_encoded_ecs_does_not_supply_the_fixed_value(self):
        original = pairs.deadline_query
        for query in (original[:-12], original[:10]+b'\0\0'+original[12:], original[:-1]+b'\xff'):
            with self.subTest(query=query.hex()), patch.object(pairs, 'deadline_query', query):
                with self.assertRaisesRegex(ValueError, 'fixed canonical ECS query'):
                    pairs.validate_ecs_retry_completion(ROOT, self.report)
