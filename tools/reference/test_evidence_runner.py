"""Both verification phases must complete before the command succeeds."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import Mock, patch

import evidence_runner


class EvidenceRunnerTests(unittest.TestCase):
    def execute(self, comparison_status, tests_pass=True):
        script = Path(__file__).with_name('verify_evidence.py')
        suite = object()
        result = SimpleNamespace(wasSuccessful=lambda: tests_pass)
        runner = Mock()
        runner.run.return_value = result
        with patch.object(evidence_runner.subprocess, 'run',
                          return_value=SimpleNamespace(returncode=comparison_status)) as compare, \
                patch.object(evidence_runner.unittest.defaultTestLoader, 'discover', return_value=suite) as discover, \
                patch.object(evidence_runner.unittest, 'TextTestRunner', return_value=runner), \
                redirect_stdout(StringIO()) as output:
            status = evidence_runner.verify_in_phases(script)
        compare.assert_called_once_with(
            [sys.executable, '-B', '-u', str(script.resolve()), '--comparisons-only'],
            cwd=script.resolve().parents[2], check=False)
        return status, discover, runner, suite, output.getvalue()

    def test_comparison_failure_cannot_pass_or_start_tests(self):
        status, discover, runner, _, output = self.execute(7)
        self.assertEqual(status, 7)
        discover.assert_not_called()
        runner.run.assert_not_called()
        self.assertEqual(output, '')

    def test_comparison_signal_remains_a_failure(self):
        status, discover, runner, _, _ = self.execute(-9)
        self.assertEqual(status, 137)
        discover.assert_not_called()
        runner.run.assert_not_called()

    def test_test_failure_propagates_after_comparisons(self):
        status, discover, runner, suite, _ = self.execute(0, tests_pass=False)
        self.assertEqual(status, 1)
        discover.assert_called_once_with(str(Path(__file__).resolve().parent))
        runner.run.assert_called_once_with(suite)

    def test_success_requires_both_phases(self):
        status, discover, runner, suite, output = self.execute(0)
        self.assertEqual(status, 0)
        discover.assert_called_once()
        runner.run.assert_called_once_with(suite)
        self.assertIn('Comparison replay completed.', output)


if __name__ == '__main__':
    unittest.main()
