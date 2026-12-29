"""Guard S04 source freshness against comment-only edits and code drift."""

import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

from verify_policy_decisions import checked_sources


SOURCE = 'crates/tdns-engine/src/lib.rs'


def commit_source(root: Path, source: bytes) -> str:
    path = root / SOURCE
    path.parent.mkdir(parents=True)
    path.write_bytes(source)
    subprocess.run(['git', 'init', '--quiet'], cwd=root, check=True)
    subprocess.run(['git', 'config', 'user.name', 'Test'], cwd=root, check=True)
    subprocess.run(['git', 'config', 'user.email', 'test@example.invalid'], cwd=root, check=True)
    subprocess.run(['git', 'add', SOURCE], cwd=root, check=True)
    subprocess.run(['git', 'commit', '--quiet', '-m', 'fixture'], cwd=root, check=True)
    return subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()


class CheckedSourcesTests(unittest.TestCase):
    def test_comment_only_rust_edit_keeps_measured_s04_source_current(self):
        measured = b'pub fn measured() { let marker = "literal // marker"; }\n'
        current = b'/// Documentation only.\npub fn measured() { /* inline */ let marker = "literal // marker"; }\n'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            commit = commit_source(root, measured)
            (root / SOURCE).write_bytes(current)
            report = dict(commit=commit, inputs={SOURCE: hashlib.sha256(measured).hexdigest()},
                          source=SOURCE, conditions={})

            checked_sources(root, report, current=True)

    def test_rust_literal_and_executable_changes_still_reopen_s04_measurement(self):
        measured = b'pub fn measured() { let marker = "literal // marker"; }\n'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            commit = commit_source(root, measured)
            report = dict(commit=commit, inputs={SOURCE: hashlib.sha256(measured).hexdigest()},
                          source=SOURCE, conditions={})

            for current in (
                b'pub fn measured() { let marker = "literal /* changed */"; }\n',
                b'pub fn measured() { let changed = "literal // marker"; }\n',
            ):
                with self.subTest(current=current):
                    (root / SOURCE).write_bytes(current)
                    with self.assertRaisesRegex(ValueError, 'code changes since S04 measurement'):
                        checked_sources(root, report, current=True)


if __name__ == '__main__':
    unittest.main()
