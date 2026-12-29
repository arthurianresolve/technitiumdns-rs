"""Exercise the reference window rules without a clock, DNS peer or .NET host."""

from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from signed_reference_window import MAX_ATTEMPTS, SECOND, MissedWindow, check_window, timed_trial


class SignedReferenceWindowTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.output = Path(work.name)
        self.enterContext(redirect_stderr(io.StringIO()))

    def test_exact_second_and_strict_midpoint(self):
        first = 5 * SECOND
        middle = first + SECOND // 2
        last = first + SECOND - 1
        for start, end, late in ((first, last, None), (first, middle - 1, False), (middle + 1, last, True)):
            check_window(dict(phase='cold', before_ns=start, after_ns=end), 5, late=late)
        for start, end, late in ((first - 1, first, None), (first, last + 1, None),
                                 (first, middle, False), (middle, last, True)):
            with self.subTest(start=start, end=end), self.assertRaises(MissedWindow):
                check_window(dict(phase='cold', before_ns=start, after_ns=end), 5, late=late)

    def test_clock_reversal_is_not_a_retryable_window_miss(self):
        reply = dict(phase='cold', before_ns=5 * SECOND, after_ns=5 * SECOND - 1)
        with self.assertRaisesRegex(ValueError, 'clock moved backwards') as error:
            check_window(reply, 5)
        self.assertNotIsInstance(error.exception, MissedWindow)

    @patch('signed_reference_window.time.time_ns', side_effect=[9 * SECOND - 1, 10 * SECOND])
    def test_new_fixture_same_index_and_only_successful_pair_returned(self, clock):
        prepared = []

        def prepare(second):
            prepared.append(dict(second=second))
            return prepared[-1]

        def run(data):
            (self.output / '93').mkdir()
            if len(prepared) == 1:
                raise MissedWindow('inception missed')
            return 'complete'

        row, paired = timed_trial(self.output, 93, 'NSEC', prepare, run)
        self.assertEqual(prepared, [dict(second=10), dict(second=12)])
        self.assertEqual(row, 'complete')
        self.assertIs(paired, prepared[-1])
        rejected = json.loads((self.output / '93-missed-1/window.json').read_bytes())
        self.assertEqual(rejected, dict(index=93, label='NSEC', attempt=1, reason='inception missed'))

    def test_repeated_miss_keeps_diagnostics_and_fails(self):
        def miss(data):
            (self.output / '4').mkdir()
            raise MissedWindow('outage missed')

        with self.assertRaisesRegex(MissedWindow, 'outage missed'):
            timed_trial(self.output, 4, 'MX', Mock(), miss)
        self.assertEqual(len(list(self.output.glob('4-missed-*/window.json'))), MAX_ATTEMPTS)
        self.assertFalse((self.output / '4').exists())

    def test_unrelated_errors_are_never_retried(self):
        for error in (ValueError('reply differs'), TimeoutError('no reply')):
            run = Mock(side_effect=error)
            with self.assertRaises(type(error)):
                timed_trial(self.output, 4, 'MX', Mock(), run)
            run.assert_called_once()
