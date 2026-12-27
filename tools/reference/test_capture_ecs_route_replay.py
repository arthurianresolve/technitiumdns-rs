"""Exercise the sequential capture driver without starting a DNS service."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ecs_route_reports import POSITIONS
from export_ecs_route_replay import capture_routes


class RouteCaptureTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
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
    def test_preflight_checks_both_builds_before_collecting(self, run):
        self.executables['observer'].with_name('build.json').unlink()
        with self.assertRaisesRegex(ValueError, 'build record'):
            self.capture()
        self.executables['observer'] = self.executables['stock']
        with self.assertRaisesRegex(ValueError, 'substituted'):
            self.capture()
        run.assert_not_called()
        self.assertFalse(self.raw.exists())
