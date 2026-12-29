"""Current evidence must bind daemon inputs without recapturing test targets."""

from pathlib import Path
import subprocess
import tempfile
import unittest

from runtime_qualification import qualify_runtime_source
from runtime_source import (
    capture_runtime_source,
    dirty_runtime_inputs,
    dirty_verification_inputs,
    is_runtime_input,
    NON_RUNTIME_TEST_MODULES,
    objects,
    runtime_changes,
    runtime_objects,
    runtime_objects_v2,
    same_runtime_source,
    validate_runtime_source,
)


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

    def test_non_runtime_targets_and_artifacts_do_not_require_recapture(self):
        benchmark = 'vendor/hickory-resolver/benches/recursor.rs'
        paths = (
            'crates/resolver/tests/answer.rs',
            'crates/resolver/examples/probe.rs',
            'vendor/proto/benches/encode.rs',
            benchmark,
            'crates/tdns-resolver/src/pool/tests.rs',
            'crates/tdns-resolver/src/pool/tests/background.rs',
            'vendor/hickory-net/src/dnssec/handle_tests.rs',
            'vendor/hickory-proto/src/serialize/binary/bin_tests.rs',
            'vendor/proto/target/debug/generated.rlib',
            'vendor/proto/Cargo.lock',
            'crates/resolver/default-test.profraw',
        )
        for path in paths:
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text('standalone Cargo target\n')
        self.commit()
        current = self.git('rev-parse', 'HEAD').strip()

        self.assertEqual(self.snapshot, capture_runtime_source(self.root, current))
        qualify_runtime_source(self.snapshot, self.root, self.revision)
        self.assertFalse(is_runtime_input(benchmark))
        self.assertNotIn(benchmark, runtime_objects(self.root, current))
        self.assertNotEqual(runtime_objects_v2(self.root, self.revision),
                            runtime_objects_v2(self.root, current))
        self.assertEqual(runtime_objects(self.root, self.revision),
                         runtime_objects(self.root, current))
        self.assertTrue(same_runtime_source(self.root, self.revision, current))
        self.assertEqual(runtime_changes(self.root, self.revision, current), [])
        validate_runtime_source(self.snapshot, self.root, self.revision)
        legacy = {'schema': 1, 'objects': objects(self.root, self.revision)}
        validate_runtime_source(legacy, self.root, self.revision)
        qualify_runtime_source(legacy, self.root, self.revision)
        schema_two = {'schema': 2, 'objects': runtime_objects_v2(self.root, self.revision)}
        self.assertNotIn(benchmark, schema_two['objects'])
        validate_runtime_source(schema_two, self.root, self.revision)
        qualify_runtime_source(schema_two, self.root, self.revision)

    def test_only_reviewed_test_modules_are_excluded(self):
        for path in NON_RUNTIME_TEST_MODULES:
            with self.subTest(path=path):
                self.assertFalse(is_runtime_input(path))

        for path in (
            'crates/tdns-resolver/src/pool.rs',
            'crates/tdns-resolver/src/unreviewed_tests.rs',
        ):
            with self.subTest(path=path):
                self.assertTrue(is_runtime_input(path))

    def test_working_and_ignored_test_changes_are_ignored_but_runtime_changes_are_not(self):
        test = self.root / 'crates/resolver/tests/answer.rs'
        test.parent.mkdir(parents=True, exist_ok=True)
        test.write_text('committed integration test\n')
        self.commit()

        test.write_text('edited integration test\n')
        ignored = self.root / 'crates/resolver/tests/generated.rs'
        ignored.write_text('ignored generated integration test\n')
        local_capture = self.root / 'crates/resolver/.reference/current-capture.json'
        local_capture.parent.mkdir(parents=True, exist_ok=True)
        local_capture.write_text('ignored local replay artifact\n')
        (self.root / '.git/info/exclude').write_text(
            'crates/resolver/tests/generated.rs\ncrates/resolver/.reference/\n')
        self.assertEqual(dirty_runtime_inputs(self.root), [])
        self.assertTrue(is_runtime_input('crates/resolver/.reference/current-capture.json'))
        validate_runtime_source(self.snapshot, self.root, self.revision)

        local_capture.unlink()
        (self.root / '.git/info/exclude').write_text(
            'crates/resolver/tests/generated.rs\n')
        unignored_reference_file = self.root / 'crates/resolver/.reference/source.rs'
        unignored_reference_file.write_text('unignored file below local reference directory\n')
        self.assertEqual(dirty_runtime_inputs(self.root),
                         ['crates/resolver/.reference/source.rs'])
        unignored_reference_file.unlink()

        runtime = self.root / 'crates/resolver/src/late.rs'
        runtime.parent.mkdir(parents=True, exist_ok=True)
        runtime.write_text('untracked production module\n')
        self.assertEqual(dirty_runtime_inputs(self.root), ['crates/resolver/src/late.rs'])
        with self.assertRaisesRegex(ValueError, 'runtime source is dirty or has untracked source'):
            validate_runtime_source(self.snapshot, self.root, self.revision)

    def test_verification_policy_must_be_committed_but_does_not_reopen_capture(self):
        checker = self.root / 'tools/reference/runtime_source.py'
        checker.write_text('committed qualification policy v2\n')
        self.assertEqual(dirty_verification_inputs(self.root),
                         ['tools/reference/runtime_source.py'])
        with self.assertRaisesRegex(ValueError, 'verification policy is dirty'):
            validate_runtime_source(self.snapshot, self.root, self.revision)

        self.commit()
        current = self.git('rev-parse', 'HEAD').strip()
        self.assertEqual(dirty_verification_inputs(self.root), [])
        self.assertTrue(same_runtime_source(self.root, self.revision, current))
        # The synthetic policy file is also present in the daemon tree fixture;
        # the runtime projection intentionally removes this one checker input.
        validate_runtime_source(self.snapshot, self.root, self.revision)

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
        self.snapshot['objects']['vendor/proto/lib.rs'] = '100644 ' + '0' * 40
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
