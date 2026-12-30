"""The S03 release replay remains valid in a detached worktree."""

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    's03_udp_destination_current_release',
    ROOT / 'qualification/s03_udp_destination_current_release.py',
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError('cannot load S03 release qualification module')
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class S03UdpDestinationReleaseTests(unittest.TestCase):
    def test_coverage_paths_match_the_captured_source_from_any_worktree_root(self):
        suffix = release.SOURCE
        for root in (Path('/home/captured/checkout'), Path('/tmp/detached/checkout')):
            with self.subTest(root=root):
                self.assertTrue(release.source_path_matches(root / suffix))
        self.assertTrue(release.source_path_matches(suffix))
        self.assertFalse(release.source_path_matches(
            Path('/tmp/detached/checkout/crates/tdns-transport/src/other.rs')))
        self.assertFalse(release.source_path_matches(
            Path('/tmp/detached/checkout/crates/other/src/udp_destination.rs')))

    def test_detached_replay_filters_embedded_paths_in_one_export(self):
        captured = str(Path('/build/checkout') / release.SOURCE)
        export = json.dumps({'data': [{'files': [{'filename': captured}]}]})
        with patch.object(subprocess, 'run'), patch.object(
                subprocess, 'check_output', return_value=export) as output, patch.object(
                release, 'mapped_branch', return_value={}) as mapped:
            _, digest = release.coverage(Path('sample.profraw'), Path('tdnsd'), Path('llvm'),
                                         dict.fromkeys(release.SITES, 1))
        output.assert_called_once()
        command = output.call_args.args[0]
        self.assertNotIn(captured, command)
        selector, = [arg.split('=', 1)[1] for arg in command if arg.startswith('--include-filename-regex=')]
        self.assertRegex(captured, selector)
        self.assertRegex(release.SOURCE.as_posix(), selector)
        for other in ('/other/src/udp_destination.rs', captured + '.old',
                      captured.replace('/crates/', '/mycrates/'), captured.replace('.rs', 'Xrs')):
            self.assertNotRegex(other, selector)
        self.assertEqual(mapped.call_count, len(release.SITES))
        self.assertEqual(digest, hashlib.sha256(export.encode()).hexdigest())

    def test_coverage_refuses_missing_or_ambiguous_source(self):
        files = [{'filename': str(Path(root) / release.SOURCE)} for root in ('/one', '/two')]
        for matches in ([], files, [{'filename': '/other/src/udp_destination.rs'}]):
            export = json.dumps({'data': [{'files': matches}]})
            with self.subTest(matches=matches), patch.object(subprocess, 'run'), patch.object(
                    subprocess, 'check_output', return_value=export), self.assertRaisesRegex(
                    ValueError, 'missing or ambiguous'):
                release.coverage(Path('sample.profraw'), Path('tdnsd'), Path('llvm'), {})

    def test_collector_digest_is_read_from_the_recorded_commit(self):
        commit = subprocess.check_output(
            ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        relative = Path(release.__file__).resolve().relative_to(ROOT)
        pinned = subprocess.check_output(
            ['git', 'show', f'{commit}:{relative.as_posix()}'], cwd=ROOT)
        self.assertEqual(release.collector_source_sha(commit),
                         hashlib.sha256(pinned).hexdigest())


if __name__ == '__main__':
    unittest.main()
