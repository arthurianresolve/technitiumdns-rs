"""The archived adapter replay must reject unreviewed changes on either side."""

import subprocess
import unittest
from unittest.mock import patch

import evaluate_udp_replies as trial
import verify_udp_history as history


def use_adapter_archive():
    """Bind mutation tests to the trial inputs before testing the recorded losses."""
    root = unittest.enterModuleContext(history.archive())
    sources = trial.sources

    # The later queue collectors resolve their own paths against the live
    # checkout. Only the original adapter needs the earlier Rust file.
    def adapter_sources():
        with patch.object(trial, 'ROOT', root):
            return sources()

    unittest.enterModuleContext(patch.object(trial, 'sources', adapter_sources))


class UdpHistoryTests(unittest.TestCase):
    def test_both_source_identities_are_required(self):
        original = subprocess.check_output(
            ['git', 'show', f'{history.TRIAL_COMMIT}:{history.DESTINATION}'], cwd=history.ROOT)
        current = (history.ROOT / history.DESTINATION).read_bytes()
        history.check_transition(original, current)
        for before, after in ((original, original), (current, current), (original, current + b' ')):
            with self.subTest(before=before == original, after=after == current):
                with self.assertRaises(ValueError):
                    history.check_transition(before, after)
