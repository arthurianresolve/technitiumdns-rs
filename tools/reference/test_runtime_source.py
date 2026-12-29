"""Current evidence must include clean vendored runtime source."""

from pathlib import Path
import subprocess
import tempfile
import unittest

from runtime_source import capture_runtime_source, validate_runtime_source


class RuntimeSourceTests(unittest.TestCase):
    def setUp(self):
        scratch = Path(__file__).resolve().parents[2] / '.reference'
        scratch.mkdir(exist_ok=True)
        self.folder = tempfile.TemporaryDirectory(prefix='source-test.', dir=scratch)
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.git('init', '-q')
        for path in ('crates/daemon.rs', 'vendor/proto/lib.rs', 'Cargo.toml',
                     'Cargo.lock', 'rust-toolchain.toml', '.cargo/config.toml',
                     'tools/reference/runtime_source.py'):
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text('synthetic source\n')
        self.commit()
        self.revision = self.git('rev-parse', 'HEAD').strip()
        self.snapshot = capture_runtime_source(self.root, self.revision)

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.root, text=True)

    def commit(self):
        self.git('add', '.')
        self.git('-c', 'user.name=Replay fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '-qm', 'Synthetic source')

    def test_vendor_changes_require_fresh_current_evidence(self):
        (self.root / 'vendor/proto/lib.rs').write_text('changed synthetic source\n')
        with self.assertRaisesRegex(ValueError, 'dirty or has untracked'):
            validate_runtime_source(self.snapshot, self.root, self.revision)
        self.commit()
        with self.assertRaisesRegex(ValueError, 'current committed source'):
            validate_runtime_source(self.snapshot, self.root, self.revision)
        validate_runtime_source(self.snapshot, self.root, self.revision,
                                require_current=False)

    def test_performance_benchmark_does_not_change_runtime_binding(self):
        benchmark = self.root / 'tools/perf/ecs_lookup.rs'
        benchmark.parent.mkdir(parents=True, exist_ok=True)
        benchmark.write_text('fn main() {}\n')
        self.commit()
        revision = self.git('rev-parse', 'HEAD').strip()

        updated = capture_runtime_source(self.root, revision)
        self.assertEqual(updated, self.snapshot)
        validate_runtime_source(self.snapshot, self.root, revision)

    def test_untracked_vendor_and_build_configuration_are_rejected(self):
        extra = self.root / 'vendor/proto/untracked.rs'
        extra.write_text('synthetic untracked source\n')
        with self.assertRaisesRegex(ValueError, 'dirty or has untracked'):
            capture_runtime_source(self.root, self.revision)
        extra.unlink()
        (self.root / '.cargo/config.toml').write_text('changed build configuration\n')
        with self.assertRaisesRegex(ValueError, 'dirty or has untracked'):
            capture_runtime_source(self.root, self.revision)

    def test_missing_and_tampered_snapshot_cannot_be_current(self):
        with self.assertRaisesRegex(ValueError, 'missing or unsupported'):
            validate_runtime_source(None, self.root, self.revision)
        validate_runtime_source(None, self.root, self.revision, require_current=False)
        self.snapshot['objects']['vendor'] = '0' * 40
        with self.assertRaisesRegex(ValueError, 'differs from its commit'):
            validate_runtime_source(self.snapshot, self.root, self.revision,
                                    require_current=False)

    def test_absent_cargo_directory_is_bound_and_ignored_config_is_rejected(self):
        self.git('rm', '-qr', '.cargo')
        self.commit()
        revision = self.git('rev-parse', 'HEAD').strip()
        snapshot = capture_runtime_source(self.root, revision)
        self.assertIsNone(snapshot['objects']['.cargo'])
        (self.root / '.git/info/exclude').write_text('.cargo/\n')
        (self.root / '.cargo').mkdir()
        (self.root / '.cargo/config.toml').write_text('ignored build settings\n')
        with self.assertRaisesRegex(ValueError, 'dirty or has untracked'):
            validate_runtime_source(snapshot, self.root, revision)


if __name__ == '__main__':
    unittest.main()
