"""Reject implausible admission evidence even when the expected addresses are intact."""
from copy import deepcopy
import unittest

from compare_native_admission import match, validate, verify


class NativeAdmissionControls(unittest.TestCase):
    def setUp(self):
        self.original = verify()
        self.rust = {k: deepcopy(self.original[k]) for k in ('quiet_ms', 'pending_ids', 'steps')}
        for step in self.rust['steps']:
            del step['dispatch_ids']
        match(self.original, self.rust)

    def test_incomplete_drain(self):
        self.original['completed'] -= 1
        with self.assertRaisesRegex(ValueError, 'cleanup'):
            validate(self.original)

    def test_local_dispatch(self):
        self.original['steps'][5]['dispatch_ids'] = [45006]
        with self.assertRaisesRegex(ValueError, 'dispatch'):
            validate(self.original)

    def test_missing_join(self):
        self.rust['pending_ids'].pop()
        with self.assertRaisesRegex(ValueError, 'observation'):
            match(self.original, self.rust)

    def test_duplicate_miss(self):
        self.rust['steps'][2]['peers'].append('default')
        with self.assertRaisesRegex(ValueError, 'observation'):
            match(self.original, self.rust)

    def test_non_authoritative_local_response(self):
        self.rust['steps'][4]['reply'][0] = '8180'
        with self.assertRaisesRegex(ValueError, 'observation'):
            match(self.original, self.rust)

    def test_drop_converted_to_reply(self):
        self.rust['steps'][6]['reply'] = self.rust['steps'][7]['reply']
        with self.assertRaisesRegex(ValueError, 'observation'):
            match(self.original, self.rust)

    def test_missing_retry_peer(self):
        self.rust['steps'][7]['peers'] = []
        with self.assertRaisesRegex(ValueError, 'observation'):
            match(self.original, self.rust)
