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

    def test_detached_replay_exports_only_the_compiled_filename(self):
        captured = str(Path('/build/checkout') / release.SOURCE)
        files = [{'filename': captured}, {'filename': '/other/src/udp_destination.rs'}]
        summary = json.dumps({'data': [{'files': files}]})
        export = '{"data": []}'
        with patch.object(subprocess, 'run'), patch.object(
                subprocess, 'check_output', side_effect=[summary, export]) as output, patch.object(
                release, 'mapped_branch', return_value={}) as mapped:
            _, digest = release.coverage(Path('sample.profraw'), Path('tdnsd'), Path('llvm'),
                                         dict.fromkeys(release.SITES, 1))
        self.assertEqual(output.call_args_list[0].args[0][-1], '-summary-only')
        self.assertEqual(output.call_args_list[1].args[0][-1], captured)
        self.assertEqual(mapped.call_count, len(release.SITES))
        self.assertEqual(digest, hashlib.sha256(export.encode()).hexdigest())

    def test_coverage_refuses_missing_or_ambiguous_source(self):
        files = [{'filename': str(Path(root) / release.SOURCE)} for root in ('/one', '/two')]
        for matches in ([], files):
            summary = json.dumps({'data': [{'files': matches}]})
            with self.subTest(matches=matches), patch.object(subprocess, 'run'), patch.object(
                    subprocess, 'check_output', return_value=summary), self.assertRaisesRegex(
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
