"""Both entry points must run the same source-bound comparisons."""

from contextlib import redirect_stdout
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

    def test_measured_zero_is_a_success_in_both_modes(self):
        checker = SimpleNamespace(__name__='zero', verify=Mock(return_value=0))
        with patch.object(followups, 'CHECKS', ((checker, 'observations'),)), redirect_stdout(StringIO()) as output:
            followups.verify()
            self.assertEqual(followups.diagnose(), 0)
        self.assertEqual(output.getvalue().splitlines(), ['0 observations', 'PASS zero', '1 passed, 0 failed'])


if __name__ == '__main__':
    unittest.main()
