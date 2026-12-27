"""Check startup slack and the caller budget across wall-clock fractions."""

import unittest

from denial_handoff_fixture import expiry_time


class ExpiryClockTests(unittest.TestCase):
    def test_rounding_preserves_startup_slack_and_strict_expiry_wait(self):
        for fraction in (0, 1, 249_999_999, 250_000_000, 250_000_001, 999_999_999):
            now = 1_798_000_000 * 10**9 + fraction
            remaining = expiry_time(now) * 10**9 - now
            with self.subTest(fraction=fraction):
                self.assertGreaterEqual(remaining, 750_000_000)
                self.assertLess(remaining, 1_750_000_000)
                self.assertLess(remaining + 1_020_000_000, 2_900_000_000)

    def test_generation_just_before_rollover_keeps_a_live_proof(self):
        self.assertEqual(expiry_time(1_798_000_000_999_999_999), 1_798_000_002)


if __name__ == '__main__':
    unittest.main()
