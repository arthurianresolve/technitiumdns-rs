"""Check ECS job admission separately from the deadlines inside each trial."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import patch

from ecs_capture_slot import ecs_slot, memory_stalled


class CaptureSlotTests(unittest.TestCase):
    def test_only_recent_full_stalls_defer_launch(self):
        for recent, expected in [('0.99', False), ('1.00', True)]:
            data = f'some avg10=20.00 avg60=4.00\nfull avg10={recent} avg60=3.00\n'
            with patch.object(Path, 'read_text', return_value=data):
                self.assertIs(memory_stalled(), expected)
        with patch.object(Path, 'read_text', side_effect=FileNotFoundError):
            self.assertFalse(memory_stalled())

    @unittest.skipUnless(sys.platform == 'linux', 'live ECS captures use Linux namespaces')
    def test_captures_exclude_other_jobs_until_release_even_on_failure(self):
        import fcntl

        original = fcntl.flock
        waiting = Event()

        def trace_lock(fd, mode):
            if not mode & fcntl.LOCK_NB:
                waiting.set()
            original(fd, mode)

        def enter(capture):
            with ecs_slot(capture=capture):
                return True

        with tempfile.TemporaryDirectory() as folder, patch.object(Path, 'home', return_value=Path(folder)), \
                patch.object(fcntl, 'flock', side_effect=trace_lock), ThreadPoolExecutor(1) as pool:
            for holder, contender in ((True, True), (True, False), (False, True)):
                waiting.clear()
                with self.subTest(holder=holder, contender=contender):
                    with self.assertRaisesRegex(RuntimeError, 'aborted'), ecs_slot(capture=holder):
                        other = pool.submit(enter, contender)
                        self.assertTrue(waiting.wait(5))
                        self.assertFalse(other.done())
                        raise RuntimeError('aborted')
                    self.assertTrue(other.result(timeout=5))
            with ecs_slot():
                self.assertTrue(pool.submit(enter, False).result(timeout=5))
