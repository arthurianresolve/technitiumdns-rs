"""Exercise the comparison independently of the committed file digests."""

import json
import unittest

from runtime_test_fixture import ROOT as WORKSPACE_ROOT, S05_FORWARDER_FIXTURE, recorded_runtime
import verify_forwarder_trials as trials


class ForwarderRefreshTests(unittest.TestCase):
    @recorded_runtime(S05_FORWARDER_FIXTURE, 'verify_forwarder_trials')
    def test_release_and_frozen_inputs(self):
        trials.CURRENT_SOURCE_REQUALIFICATION = (
            WORKSPACE_ROOT / 'evidence/s05/integrated-forwarder-current-source-requalification.json')
        trials.verify()

    def test_reject_changed_observations(self):
        prior = trials.S05 / 'forwarder-trials-f81a7e3-same-binary.json'
        expected = trials.outcomes(json.loads(prior.read_bytes()))
        binary = json.loads((trials.FOLDER / 'build.json').read_bytes())['stock']['binary_sha256']
        for path, value in (
            (('cache', 0, 'binary_sha256'), '0' * 64),
            (('cache', 1, 'phases', 'pressure', 'hot_peer_calls'), False),
            (('cache', 0, 'phases', 'recovery', 'answers'), 127),
            (('backoff', 1, 'rows', 1, 'peer_a'), 1),
            (('backoff', 1, 'rows', 4, 'winner'), 'b'),
        ):
            with self.subTest(path=path):
                report = json.loads((trials.FOLDER / 'run-a.json').read_bytes())
                node = report
                for field in path[:-1]:
                    node = node[field]
                node[path[-1]] = value
                with self.assertRaisesRegex(ValueError, 'binary differs|observations differ'):
                    trials.compare(report, expected, binary)
