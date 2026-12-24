"""Check ordered parallel collection, native exits and timeout descendant cleanup."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from capture_process import collect_profiles, run_trial


class CaptureProcessTests(unittest.TestCase):
    def test_parallel_jobs_overlap_but_results_keep_the_declared_order(self):
        ready = threading.Barrier(2)
        def capture(value):
            ready.wait(timeout=5)
            return value * 2
        self.assertEqual(collect_profiles([3, 1], capture, 2), [6, 2])

    def test_serial_default_and_worker_bounds_preserve_failures(self):
        seen = []
        self.assertEqual(collect_profiles([2, 1], lambda v: seen.append(v) or v), [2, 1])
        self.assertEqual(seen, [2, 1])
        for workers in (0, 9, True, 1.0):
            with self.subTest(workers=workers), self.assertRaises(ValueError):
                collect_profiles([], lambda v: v, workers)
        with self.assertRaisesRegex(ValueError, 'profile failure'):
            collect_profiles([0], lambda _: (_ for _ in ()).throw(ValueError('profile failure')), 2)

    def test_native_output_and_nonzero_exit_are_retained(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name); log = folder / 'worker.log'
            pid = run_trial([sys.executable, '-c', 'import os;print("captured",os.getpid())'], cwd=folder, log=log)
            self.assertEqual(log.read_text().strip(), f'captured {pid}')
            with self.assertRaises(subprocess.CalledProcessError) as error:
                run_trial([sys.executable, '-c', 'raise SystemExit(7)'], cwd=folder, log=log)
            self.assertEqual(error.exception.returncode, 7)

    @unittest.skipUnless(os.name == 'posix' and Path('/proc').exists(), 'isolated Linux capture process groups')
    def test_every_exit_stops_owned_descendants(self):
        for mode in ('success', 'failure', 'timeout'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as name:
                folder = Path(name); identity = folder / 'child.pid'
                ending = 'time.sleep(120)' if mode == 'timeout' else 'raise SystemExit(7)' if mode == 'failure' else ''
                script = ('import pathlib,subprocess,sys,time;'
                          'child=subprocess.Popen([sys.executable,"-c","import time;time.sleep(120)"]);'
                          'pathlib.Path(sys.argv[1]).write_text(str(child.pid));' + ending)
                command = [sys.executable, '-c', script, str(identity)]
                if mode == 'timeout':
                    with self.assertRaises(subprocess.TimeoutExpired):
                        run_trial(command, cwd=folder, log=folder / 'worker.log', timeout=2)
                elif mode == 'failure':
                    with self.assertRaises(subprocess.CalledProcessError):
                        run_trial(command, cwd=folder, log=folder / 'worker.log')
                else:
                    run_trial(command, cwd=folder, log=folder / 'worker.log')
                self.assertTrue(identity.exists(), 'descendant control never launched')
                status = Path('/proc') / identity.read_text() / 'stat'
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    try:
                        if status.read_text().split(') ', 1)[1][0] in ('Z', 'X'):
                            break
                    except (FileNotFoundError, ProcessLookupError):
                        break
                    time.sleep(.01)
                else:
                    self.fail('capture returned with a running descendant')


if __name__ == '__main__':
    unittest.main()
