"""Both entry points must run the same source-bound comparisons."""

from contextlib import ExitStack, redirect_stdout
from io import StringIO
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import verify_s05_followups as followups


class FollowupTests(unittest.TestCase):
    def test_private_route_schedules_are_distinct(self):
        routes = [args for checker, _, *args in followups.CHECKS
                  if checker is followups.verify_private_ecs_routes]
        base = followups.ROOT / 'evidence/s05'
        self.assertEqual(routes, [[], [base / 'private-tcp-routes'],
                                  [base / 'private-additional-routes']])

    def test_integrated_failure_stops_but_diagnosis_keeps_the_failure(self):
        stale = SimpleNamespace(__name__='stale', verify=Mock(side_effect=ValueError('runtime changed')))
        later = SimpleNamespace(__name__='later', verify=Mock(return_value=0))
        route = followups.ROOT / 'evidence/s05/private-tcp-routes'
        checks = ((stale, 'first'), (later, 'second', route))
        with patch.object(followups, 'CHECKS', checks), redirect_stdout(StringIO()) as output:
            with self.assertRaisesRegex(ValueError, 'runtime changed'):
                followups.verify()
            later.verify.assert_not_called()
            self.assertEqual(followups.diagnose(), 1)
        later.verify.assert_called_once_with(route)
        self.assertIn('FAIL stale ValueError runtime changed', output.getvalue())
        self.assertIn('PASS later (private-tcp-routes)', output.getvalue())

    def test_signed_diagnosis_keeps_all_nine_checks_and_reports_failures(self):
        names = ['verify_denial_corpus', 'verify_denial_handoff', 'verify_insecure_child',
                 'verify_validation_lifetimes', 'verify_denial_bounds', 'verify_signed_stale_ttl',
                 'verify_signed_original', 'verify_signed_shapes', 'verify_integrated_bounds']
        subset = followups.DENIAL_CHECKS + followups.SIGNED_EXPIRY_CHECKS
        self.assertEqual([entry for entry in followups.CHECKS if entry in subset], list(subset))
        with ExitStack() as stack, redirect_stdout(StringIO()) as output:
            mocks = {checker.__name__: stack.enter_context(patch.object(checker, 'verify'))
                     for checker in dict.fromkeys(entry[0] for entry in followups.CHECKS)}
            mocks['verify_signed_original'].side_effect = ValueError('driver changed')
            self.assertEqual(followups.diagnose(signed_reference=True), 1)
        self.assertEqual([name for name, check in mocks.items() if check.called], names)
        for name in names:
            mocks[name].assert_called_once_with()
        self.assertIn('Signed reference subset (9 of ', output.getvalue())
        self.assertIn('FAIL verify_signed_original ValueError driver changed', output.getvalue())
        self.assertIn('8 passed, 1 failed', output.getvalue())

    def test_measured_zero_is_a_success_in_both_modes(self):
        checker = SimpleNamespace(__name__='zero', verify=Mock(return_value=0))
        with patch.object(followups, 'CHECKS', ((checker, 'observations'),)), redirect_stdout(StringIO()) as output:
            followups.verify()
            self.assertEqual(followups.diagnose(), 0)
        self.assertEqual(output.getvalue().splitlines(), ['0 observations', 'PASS zero', '1 passed, 0 failed'])


if __name__ == '__main__':
    unittest.main()
