"""Exercise child socket paths, inherited settings, failures and cleanup."""

import io
import json
import os
from pathlib import Path
import signal
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import run_workspace_tests as runner
import run_parallel_workspace_tests as parallel


class WorkspaceRunnerTests(unittest.TestCase):
    def setUp(self):
        scratch = runner.ROOT / '.reference'
        scratch.mkdir(exist_ok=True)
        self.temporary = TemporaryDirectory(dir=scratch)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / ('deep-checkout-' * 12)
        self.root.mkdir()
        self.binary = Path(self.temporary.name) / 'bin'
        self.binary.mkdir()
        cargo = self.binary / 'cargo'
        cargo.write_text(f'''#!{sys.executable}
import json, os, pathlib, signal, socket, sys
temporary = pathlib.Path(os.environ['TMPDIR']).resolve()
probe = temporary / 'tdns-control-cleanup-4294967295'
probe.mkdir()
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
    listener.bind(str(probe / 'authority-control.sock'))
pathlib.Path(os.environ['RESULT']).write_text(json.dumps(dict(
    args=sys.argv[1:], temporary=str(temporary), data=str(temporary.resolve()),
    mode=temporary.resolve().stat().st_mode & 0o777,
    target=os.environ['CARGO_TARGET_DIR'], cwd=os.getcwd(),
    aliases=[os.environ[key] for key in ('TMPDIR', 'TMP', 'TEMP')])))
if os.environ.get('CHILD_SIGNAL'):
    os.kill(os.getpid(), signal.SIGTERM)
sys.exit(int(os.environ.get('CHILD_EXIT', '0')))
''')
        cargo.chmod(0o700)
        self.result = Path(self.temporary.name) / 'result.json'
        self.original = self.root / 'inherited-long-temp'
        self.original.mkdir()
        self.sentinel = self.original / 'preserve'
        self.sentinel.write_text('caller owned')
        self.environment = dict(PATH=str(self.binary), RESULT=str(self.result),
                                TMPDIR=str(self.original), CARGO_TARGET_DIR='keep-this-target')

    def invoke(self, arguments=(), **extra):
        with patch.dict(os.environ, self.environment | extra):
            code = runner.run(list(arguments), root=self.root)
        record = json.loads(self.result.read_text())
        self.assertEqual(record['target'], 'keep-this-target')
        self.assertEqual(record['cwd'], str(self.root))
        self.assertEqual(record['mode'], 0o700)
        self.assertEqual(record['aliases'], [record['temporary']] * 3)
        self.assertEqual(Path(record['data']).parent, Path('/var/tmp').resolve())
        self.assertEqual(record['temporary'], record['data'])
        self.assertFalse(Path(record['data']).exists())
        self.assertEqual(self.sentinel.read_text(), 'caller owned')
        return code, record

    def test_long_checkout_and_inherited_tmpdir_support_real_unix_socket(self):
        code, record = self.invoke()
        self.assertEqual(code, 0)
        self.assertEqual(record['args'], ['+1.99.1', 'test', '--locked', '--offline', '--workspace'])

    def test_targeted_arguments_and_test_failure_survive_cleanup(self):
        code, record = self.invoke(['-p', 'tdnsd', '--', '--exact'], CHILD_EXIT='37')
        self.assertEqual(code, 37)
        self.assertEqual(record['args'][-4:], ['-p', 'tdnsd', '--', '--exact'])

    def test_signal_failure_is_not_reported_as_success(self):
        code, _ = self.invoke(CHILD_SIGNAL='1')
        self.assertEqual(code, 128 + signal.SIGTERM)


class ParallelWorkspaceTests(unittest.TestCase):
    @staticmethod
    def artifact(kind, name, test=True):
        return dict(reason='compiler-artifact', executable=name, profile=dict(test=test),
                    target=dict(kind=[kind], name=name))

    def test_partition_covers_new_targets_and_duplicate_names_once(self):
        rows = [self.artifact('lib', 'library'), self.artifact('bin', 'daemon'),
                self.artifact('test', 'blocking'), self.artifact('test', 'blocking'),
                self.artifact('test', 'new_suite'), self.artifact('example', 'helper', False),
                dict(reason='build-finished', success=True)]
        self.assertEqual(parallel.selections(rows), (
            ['--workspace', '--test', 'blocking'],
            ['--workspace', '--lib', '--bins', '--test', 'new_suite']))
        self.assertIsNone(parallel.selections(rows + [self.artifact('example', 'new_harness')]))
        multi = self.artifact('lib', 'other_library')
        multi['target']['kind'].append('cdylib')
        self.assertIsNone(parallel.selections(rows + [multi]))
        self.assertIsNone(parallel.selections([]))

    def test_build_failure_prevents_test_execution(self):
        with patch.object(parallel.subprocess, 'run', return_value=parallel.subprocess.CompletedProcess([], 41)), \
                patch.object(parallel, 'run') as launch:
            self.assertEqual(parallel.main(), 41)
            launch.assert_not_called()

    def test_both_groups_and_doctests_are_required(self):
        for failed in ('first', 'second', '--doc'):
            calls = []

            def execute(args, *, output=None):
                calls.append(args[-1])
                if output is not None:
                    output.write(args[-1].encode())
                return 42 if args[-1] == failed else 0

            with self.subTest(failed=failed), patch.object(parallel, 'run', side_effect=execute), \
                    patch.object(parallel.sys, 'stdout', buffer=io.BytesIO()) as console, \
                    patch.object(parallel, 'selections', return_value=(['first'], ['second'])), \
                    patch.object(parallel.subprocess, 'run', return_value=parallel.subprocess.CompletedProcess([], 0, b'')):
                self.assertEqual(parallel.main(), 42)
                self.assertCountEqual(calls, ['first', 'second', '--doc'])
                self.assertEqual(console.buffer.getvalue(), b'second')


if __name__ == '__main__':
    unittest.main()
