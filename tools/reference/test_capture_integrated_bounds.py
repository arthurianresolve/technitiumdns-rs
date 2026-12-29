"""Exercise the reporting-off schedule without sleeping or launching the daemon."""

from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import call, patch

import capture_integrated_bounds as capture
from signed_reference_window import MissedWindow, SECOND


class IntegratedWindowTests(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(tempfile.TemporaryDirectory())
        self.output = Path(work)
        self.enterContext(redirect_stderr(StringIO()))
        self.profile = dict(kind='NSEC3', value='expiration')

    def test_only_the_missed_boundary_gets_a_new_fixture(self):
        before, after = dict(value='plain'), dict(value='plain+salted')
        order = [before, self.profile, after]
        with patch.object(capture, 'fixtures', return_value=iter(['plain', 'both'])) as controls, \
                patch.object(capture, 'fixture_for', side_effect=['old', 'fresh']) as prepare, \
                patch('signed_reference_window.time.time_ns', side_effect=[SECOND, 2 * SECOND]), \
                patch.object(capture, 'trial', side_effect=[1, MissedWindow('late'), 2, 3]) as trial:
            self.assertEqual(list(capture.trials('daemon', self.output, 36, order)), [1, 2, 3])
        controls.assert_called_once_with([before, after])
        self.assertEqual(prepare.call_args_list, [call(self.profile, now=3), call(self.profile, now=4)])
        self.assertEqual(trial.call_args_list, [
            call('daemon', before, 36, 'plain'), call('daemon', self.profile, 37, 'old'),
            call('daemon', self.profile, 37, 'fresh'), call('daemon', after, 38, 'both')])
        self.assertTrue((self.output / '37-missed-1/window.json').is_file())

    def test_authority_failure_stops_the_schedule(self):
        with patch.object(capture, 'fixture_for'), \
                patch.object(capture, 'trial', side_effect=ValueError('wrong authority')) as trial:
            with self.assertRaisesRegex(ValueError, 'wrong authority'):
                list(capture.trials('daemon', self.output, 0, [self.profile]))
        trial.assert_called_once()
