"""Raw-profile export creates private scratch storage when replaying a snapshot."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import q046_native_quiescence_release as collector


class ProfileExportTests(unittest.TestCase):
    def test_export_digest_ignores_snapshot_root(self):
        left = json.dumps({'filename': '/worktree-a/crates/tdns-resolver/src/native_sockets.rs'})
        right = json.dumps({'filename': '/worktree-b/crates/tdns-resolver/src/native_sockets.rs'})

        self.assertNotEqual(hashlib.sha256(left.encode()).hexdigest(),
                            hashlib.sha256(right.encode()).hexdigest())
        self.assertEqual(
            collector.stable_export_sha256(left, Path('/worktree-a')),
            collector.stable_export_sha256(right, Path('/worktree-b')),
        )

    def test_export_digest_ignores_capture_root_in_snapshot(self):
        captured = json.dumps({'filename': '/capture/root/crates/tdns-resolver/src/native_sockets.rs'})
        replayed = json.dumps({'filename': '/capture/root/crates/tdns-resolver/src/native_sockets.rs'})

        self.assertEqual(
            collector.stable_export_sha256(captured, Path('/capture/root')),
            collector.stable_export_sha256(
                replayed, Path('/snapshot/root'), Path('/capture/root'),
            ),
        )

    def test_export_creates_missing_scratch_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'tdnsd'
            profile = root / 'run.profraw'
            binary.write_bytes(b'binary')
            profile.write_bytes(b'raw profile')
            scratch = root / 'snapshot' / '.reference' / 'profiles' / 'scratch'

            def merge(args, **kwargs):
                merged = Path(args[args.index('-o') + 1])
                self.assertTrue(merged.parent.is_dir())
                merged.write_bytes(b'merged profile')
                return None

            exported_json = json.dumps({'data': [{'functions': []}]})
            with patch.object(collector.subprocess, 'run', side_effect=merge), \
                    patch.object(collector.subprocess, 'check_output', return_value=exported_json):
                result = collector.export_profile(
                    binary, root / 'llvm-tools', profile, scratch,
                )

            self.assertTrue(scratch.is_dir())
            self.assertEqual(result['data'], [{'functions': []}])
            self.assertEqual(
                result['export_sha256'],
                hashlib.sha256(exported_json.encode()).hexdigest(),
            )

    def test_export_maps_captured_source_root_to_replay_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'tdnsd'
            profile = root / 'run.profraw'
            binary.write_bytes(b'binary')
            profile.write_bytes(b'raw profile')
            captured_root = root / 'capture'
            scratch = root / 'scratch'
            export_args = []

            def merge(args, **kwargs):
                merged = Path(args[args.index('-o') + 1])
                merged.write_bytes(b'merged profile')
                return None

            def export(args, **kwargs):
                export_args.extend(args)
                return json.dumps({'data': [{'functions': []}]})

            with patch.object(collector.subprocess, 'run', side_effect=merge), \
                    patch.object(collector.subprocess, 'check_output', side_effect=export):
                collector.export_profile(
                    binary, root / 'llvm-tools', profile, scratch, captured_root,
                )

            self.assertIn(
                f'--path-equivalence={captured_root.resolve()},{collector.ROOT.resolve()}',
                export_args,
            )

    def test_export_omits_path_equivalence_when_source_root_matches(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'tdnsd'
            profile = root / 'run.profraw'
            binary.write_bytes(b'binary')
            profile.write_bytes(b'raw profile')
            export_args = []

            def merge(args, **kwargs):
                merged = Path(args[args.index('-o') + 1])
                merged.parent.mkdir(parents=True, exist_ok=True)
                merged.write_bytes(b'merged profile')
                return None

            def export(args, **kwargs):
                export_args.extend(args)
                return json.dumps({'data': [{'functions': []}]})

            with patch.object(collector.subprocess, 'run', side_effect=merge), \
                    patch.object(collector.subprocess, 'check_output', side_effect=export):
                collector.export_profile(
                    binary, root / 'llvm-tools', profile, root / 'scratch', collector.ROOT,
                )

            self.assertFalse(any(arg.startswith('--path-equivalence=') for arg in export_args))


if __name__ == '__main__':
    unittest.main()
