"""Exercise child socket paths, inherited settings, failures and cleanup."""

import json
import os
from pathlib import Path
import signal
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import run_workspace_tests as runner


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


if __name__ == '__main__':
    unittest.main()
