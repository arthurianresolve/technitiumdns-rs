"""Exercise the isolated capture driver without starting a DNS service."""

from pathlib import Path
import subprocess
import tempfile
from threading import Barrier, Lock
import unittest
from unittest.mock import patch

from ecs_route_reports import POSITIONS
from export_ecs_route_replay import capture_routes


class RouteCaptureTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        home = patch('ecs_capture_slot.Path.home', return_value=self.root)
        home.start()
        self.addCleanup(home.stop)
        pressure = patch('ecs_capture_slot.memory_stalled', return_value=False)
        self.stalled = pressure.start()
        self.addCleanup(pressure.stop)
        self.raw = self.root / 'raw'
        self.executables = {}
        for role in ('stock', 'observer'):
            folder = self.root / role
            folder.mkdir()
            (folder / 'build.json').touch()
            binary = folder / 'tdnsd'
            binary.touch()
            self.executables[role] = binary

    def capture(self):
        capture_routes('source_zero_views', self.raw, self.executables, self.root)

    @patch('export_ecs_route_replay.subprocess.run')
    def test_runs_one_capture_per_position_and_role_without_changing_workers(self, run):
        self.capture()
        self.assertEqual(self.raw.stat().st_mode & 0o077, 0)
        expected = [(pos, role) for pos in POSITIONS for role in ('stock', 'observer')]
        for call, (pos, role) in zip(run.call_args_list, expected, strict=True):
            cmd, = call.args
            self.assertEqual(Path(cmd[2]).name, 'capture_source_zero_views.py')
            self.assertEqual(cmd[3], 'capture')
            options = dict(zip(cmd[4::2], cmd[5::2], strict=True))
            output = self.raw / f'source_zero_views-{role}-{pos}'
            self.assertEqual(options, {
                '--position': pos, '--role': role, '--output': str(output),
                '--daemon': str(self.executables[role]),
                '--build-info': str(self.executables[role].with_name('build.json')),
                **({'--observer-source': str(self.root)} if role == 'observer' else {}),
            })
            self.assertTrue(call.kwargs['check'])
            self.assertEqual(call.kwargs['stdout'].name, str(output.with_suffix('.log')))
            self.assertTrue(call.kwargs['stdout'].closed)

    @patch('export_ecs_route_replay.subprocess.run')
    def test_failed_capture_stops_the_series_and_preserves_partial_logs(self, run):
        run.side_effect = [None, subprocess.CalledProcessError(1, ['capture'])]
        with self.assertRaises(subprocess.CalledProcessError):
            self.capture()
        self.assertEqual(run.call_count, 2)
        self.assertEqual(len(list(self.raw.glob('*.log'))), 2)
        with self.assertRaises(FileExistsError):
            self.capture()
        self.assertEqual(run.call_count, 2)

    @patch('export_ecs_route_replay.subprocess.run')
    def test_view_schedules_keep_one_collector_even_when_pairing_requested(self, run):
        with patch('export_ecs_route_replay.collect_profiles') as pool:
            capture_routes('source_zero_views', self.raw, self.executables, self.root, parallel_roles=True)
        pool.assert_not_called()
        self.assertEqual(run.call_count, 6)
        self.assertEqual(self.stalled.call_count, 6)

    @patch('export_ecs_route_replay.subprocess.run')
    def test_pressure_delays_launch_and_never_retries_an_observation(self, run):
        self.stalled.side_effect = [True, False, True, True]
        with patch('ecs_capture_slot.time.sleep') as sleep, patch(
                'ecs_capture_slot.time.monotonic', side_effect=[0, 5, 65]):
            with self.assertRaisesRegex(RuntimeError, 'pressure persisted'):
                self.capture()
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(len(list(self.raw.glob('*.log'))), 1)

    @patch('export_ecs_route_replay.subprocess.run')
    def test_parallel_roles_share_only_the_position(self, run):
        barrier = Barrier(2, timeout=5)
        events = []
        lock = Lock()

        def collect(command, **kwargs):
            options = dict(zip(command[4::2], command[5::2], strict=True))
            position, role = options['--position'], options['--role']
            output = self.raw / f'source_zero_routes-{role}-{position}'
            self.assertEqual(options['--output'], str(output))
            self.assertEqual(options['--daemon'], str(self.executables[role]))
            self.assertEqual(kwargs['stdout'].name, str(output.with_suffix('.log')))
            with lock:
                events.append((position, role))
            barrier.wait()

        run.side_effect = collect
        capture_routes('source_zero_routes', self.raw, self.executables, self.root, parallel_roles=True)
        self.assertEqual(len(events), 6)
        for index, position in enumerate(POSITIONS):
            self.assertEqual(set(events[index * 2:index * 2 + 2]),
                             {(position, 'stock'), (position, 'observer')})

    @patch('export_ecs_route_replay.subprocess.run')
    def test_parallel_failure_joins_the_other_role_and_stops_before_next_position(self, run):
        barrier = Barrier(2, timeout=5)

        def collect(command, **kwargs):
            barrier.wait()
            if 'observer' in command:
                raise subprocess.CalledProcessError(1, command)

        run.side_effect = collect
        with self.assertRaises(subprocess.CalledProcessError):
            capture_routes('source_zero_routes', self.raw, self.executables, self.root, parallel_roles=True)
        self.assertEqual(run.call_count, 2)
        self.assertTrue(all(call.kwargs['stdout'].closed for call in run.call_args_list))
        self.assertEqual(len(list(self.raw.glob('*default.log'))), 2)

    @patch('export_ecs_route_replay.subprocess.run')
    def test_preflight_checks_both_builds_before_collecting(self, run):
        self.executables['observer'].with_name('build.json').unlink()
        with self.assertRaisesRegex(ValueError, 'build record'):
            self.capture()
        self.executables['observer'] = self.executables['stock']
        with self.assertRaisesRegex(ValueError, 'substituted'):
            self.capture()
        run.assert_not_called()
        self.assertFalse(self.raw.exists())
