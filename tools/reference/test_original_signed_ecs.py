import json
import unittest
from unittest.mock import patch

from check_original_signed_ecs import REFERENCE, ROOT, verify_trial


class OriginalSignedEcsTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / 'evidence/s05/resolver-original-signed-ecs-5de1604.json'
        self.trials = json.loads(path.read_bytes())['trials']
        self.assemblies = json.loads(REFERENCE.read_bytes())['provenance']['assemblies']

    def test_requires_wire_observation_of_the_broad_answer(self):
        trial = self.trials[0]
        with patch.dict(trial['rows'][4], address='192.0.2.10'):
            with self.assertRaisesRegex(ValueError, 'wire outcome differs'):
                verify_trial(trial, self.assemblies)

    def test_separates_expired_entry_from_the_returned_answer(self):
        trial = self.trials[0]
        with patch.dict(trial['rows'][6]['retained'][0], expired=False):
            with self.assertRaisesRegex(ValueError, 'retained entry differs'):
                verify_trial(trial, self.assemblies)

    def test_requires_warm_peer_silence_on_longer_source(self):
        trial = next(row for row in self.trials if row['schedule'] == 'exact')
        row = trial['rows'][3]
        with patch.dict(row, peer_queries=row['peer_queries'] + 1):
            with self.assertRaisesRegex(ValueError, 'warm lookup caused peer work'):
                verify_trial(trial, self.assemblies)

    def test_rejects_host_prefix_as_the_original_cold_echo(self):
        trial = self.trials[0]
        with patch.dict(trial['rows'][0]['ecs'], source=32):
            with self.assertRaisesRegex(ValueError, 'wire outcome differs'):
                verify_trial(trial, self.assemblies)
