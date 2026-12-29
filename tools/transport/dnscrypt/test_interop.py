"""Controls for asynchronous signal diagnostics in the DNSCrypt fixture."""

import io
import unittest

from interop import expect_reload


SNAPSHOT = ("client_admission version=1 registered_clients=0\n"
            "resource=connection active=0\n"
            "resource=stream active=0\n"
            "resource=resolver_waiter active=0\n")
REJECTED = "DNSCrypt reload rejected, keeping previous bundle source=signal: invalid bundle\n"
RELOADED = "DNSCrypt bundle reloaded, latest expiry 123 source=signal schedule=[]\n"
REJECT_PREFIX = "DNSCrypt reload rejected, keeping previous bundle source=signal:"
RELOAD_PREFIX = "DNSCrypt bundle reloaded, latest expiry "


class ReloadDiagnosticTests(unittest.TestCase):
    def test_reload_result_can_arrive_before_the_admission_snapshot(self):
        output = io.StringIO(REJECTED + SNAPSHOT + RELOADED)
        expect_reload(output, REJECT_PREFIX)
        expect_reload(output, RELOAD_PREFIX)
        self.assertEqual(output.read(), "")

    def test_reload_result_can_arrive_after_the_admission_snapshot(self):
        output = io.StringIO(SNAPSHOT + REJECTED + SNAPSHOT + RELOADED)
        expect_reload(output, REJECT_PREFIX)
        expect_reload(output, RELOAD_PREFIX)

    def test_delayed_snapshots_from_both_signals_can_precede_the_second_result(self):
        output = io.StringIO(REJECTED + SNAPSHOT + SNAPSHOT + RELOADED)
        expect_reload(output, REJECT_PREFIX)
        expect_reload(output, RELOAD_PREFIX)

    def test_wrong_result_unexpected_diagnostic_and_eof_are_rejected(self):
        for output in (RELOADED, "DNSCrypt listener stopped\n", "unrelated diagnostic\n", ""):
            with self.subTest(output=output), self.assertRaises(AssertionError):
                expect_reload(io.StringIO(SNAPSHOT + output), REJECT_PREFIX)

    def test_missing_result_cannot_consume_unbounded_snapshots(self):
        with self.assertRaisesRegex(AssertionError, "missing reload result"):
            expect_reload(io.StringIO(SNAPSHOT * 3), REJECT_PREFIX)


if __name__ == "__main__":
    unittest.main()
