"""The archived adapter replay must reject unreviewed changes on either side."""

import subprocess
import unittest

import verify_udp_history as history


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
