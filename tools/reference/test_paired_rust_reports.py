"""Mutation checks for role-specific, source-qualified Rust report selection."""

import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from runtime_test_fixture import verify_routes
from paired_rust_reports import candidates


class CandidateReportTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name)
        self.archive = self.folder / 'rust-608c18b5.json.gz'
        self.archive.write_bytes(gzip.compress(b'{}', mtime=0))
        self.previous = self.folder / 'rust-d91aae8d.json.gz'
        self.previous.write_bytes(gzip.compress(b'{"archive": 2}', mtime=0))
        self.prior = self.folder / 'rust-a7330b6f.json.gz'
        self.prior.write_bytes(gzip.compress(b'{"archive": 3}', mtime=0))
        self.pre_accounting = self.folder / 'rust-0ffdc971.json.gz'
        self.pre_accounting.write_bytes(gzip.compress(b'{"archive": 4}', mtime=0))
        self.pre_index = self.folder / 'rust-b142287c.json.gz'
        self.pre_index.write_bytes(gzip.compress(b'{"archive": 5}', mtime=0))
        self.path = self.folder / 'rust-ee75756b.json.gz'
        self.reports = {f'{role}-{pos}': {'build': {'role': role}} for role in ('stock', 'observer')
                        for pos in ('default', 'native')}

    def write(self):
        data = gzip.compress(json.dumps(self.reports).encode(), mtime=0)
        self.path.write_bytes(data)
        return {'608c18b5': hashlib.sha256(self.archive.read_bytes()).hexdigest(),
                'd91aae8d': hashlib.sha256(self.previous.read_bytes()).hexdigest(),
                'a7330b6f': hashlib.sha256(self.prior.read_bytes()).hexdigest(),
                '0ffdc971': hashlib.sha256(self.pre_accounting.read_bytes()).hexdigest(),
                'b142287c': hashlib.sha256(self.pre_index.read_bytes()).hexdigest(),
                'ee75756b': hashlib.sha256(data).hexdigest()}

    def load(self, digests, current=True):
        return candidates(self.folder, digests, require_current=current, positions=['default', 'native'])

    def test_repeated_view_schedules_require_the_corrected_collector(self):
        for name in ('overlap-views', 'source-zero-views'):
            with self.subTest(name=name):
                folder = self.folder / name
                folder.mkdir()
                digests = self.write()
                with self.assertRaisesRegex(ValueError, 'revisions differ'):
                    candidates(folder, digests, require_current=True)
                for path in (self.archive, self.previous, self.pre_accounting, self.pre_index, self.path):
                    (folder / path.name).write_bytes(path.read_bytes())
                (folder / 'rust-946a9264.json.gz').write_bytes(self.prior.read_bytes())
                digests['946a9264'] = digests.pop('a7330b6f')
                self.assertEqual(candidates(folder, digests, require_current=True,
                                            positions=['default', 'native']), self.reports)

    def test_refreshed_schedule_pins_each_earlier_revision(self):
        digests = self.write()
        folder = self.folder / 'pinned-pq-positive'
        folder.mkdir()
        for path in (self.archive, self.previous, self.prior, self.pre_accounting, self.pre_index, self.path):
            (folder / path.name).write_bytes(path.read_bytes())
        with self.assertRaisesRegex(ValueError, 'revisions differ'):
            candidates(folder, digests, require_current=True)
        data = gzip.compress(b'{"stock":{"build":1},"observer":{"build":2}}', mtime=0)
        for index, revision in enumerate(('bc8be5d9', '6e772bdb', '97b09ef5', '83de0832'), start=6):
            archive = folder / f'rust-{revision}.json.gz'
            archive.write_bytes(gzip.compress(json.dumps({'archive': index}).encode(), mtime=0))
            digests[revision] = hashlib.sha256(archive.read_bytes()).hexdigest()
        (folder / self.path.name).write_bytes(data)
        digests['ee75756b'] = hashlib.sha256(data).hexdigest()
        self.assertEqual(candidates(folder, digests, require_current=True)['stock']['build'], 1)
        for revision in digests:
            incomplete = digests.copy()
            del incomplete[revision]
            with self.subTest(missing=revision), self.assertRaisesRegex(ValueError, 'revisions differ'):
                candidates(folder, incomplete, require_current=True)
            path = folder / f'rust-{revision}.json.gz'
            original = path.read_bytes()
            path.write_bytes(b'changed')
            with self.subTest(revision=revision), self.assertRaisesRegex(ValueError, f'digest differs at {revision}'):
                candidates(folder, digests, require_current=True)
            path.write_bytes(original)

    def test_previous_capture_is_required_even_after_refresh(self):
        digests = self.write()
        self.prior.write_bytes(self.previous.read_bytes())
        with self.assertRaisesRegex(ValueError, 'digest differs at a7330b6f'):
            self.load(digests)
        del digests['a7330b6f']
        with self.assertRaisesRegex(ValueError, 'revisions differ'):
            self.load(digests)

    def test_digest_precedes_decompression(self):
        digest = self.write()
        self.assertEqual(self.load(digest), self.reports)
        self.path.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'digest differs'):
            self.load(digest)

    def test_incomplete_route_pair(self):
        del self.reports['observer-native']
        with self.assertRaisesRegex(ValueError, 'roles or positions'):
            self.load(self.write())

    def test_build_changed_between_routes(self):
        self.reports['stock-native']['build']['role'] = 'observer'
        with self.assertRaisesRegex(ValueError, 'changed builds'):
            self.load(self.write())

    def test_current_mode_is_explicit(self):
        with self.assertRaisesRegex(ValueError, 'must be boolean'):
            self.load(self.write(), 0)

    def test_archive_is_pinned_before_current_decode(self):
        digests = self.write()
        self.archive.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'digest differs at 608c18b5'):
            self.load(digests)

    def test_second_archive_cannot_be_ignored_or_replaced(self):
        digests = self.write()
        self.previous.write_bytes(self.archive.read_bytes())
        with self.assertRaisesRegex(ValueError, 'digest differs at d91aae8d'):
            self.load(digests)
        del digests['d91aae8d']
        with self.assertRaisesRegex(ValueError, 'revisions differ'):
            self.load(digests)

    def test_current_capture_cannot_fall_back_to_archive(self):
        digests = self.write()
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.load(digests)
        del digests['a7330b6f']
        with self.assertRaisesRegex(ValueError, 'revisions differ'):
            self.load(digests)

    def test_swapping_pinned_files_cannot_select_the_previous_capture(self):
        digests = self.write()
        previous, current = self.archive.read_bytes(), self.path.read_bytes()
        self.archive.write_bytes(current)
        self.path.write_bytes(previous)
        with self.assertRaisesRegex(ValueError, 'digest differs at 608c18b5'):
            self.load(digests)


class RepeatReportTests(unittest.TestCase):
    def test_each_current_comparison_rejects_an_incomplete_repeat(self):
        import verify_original_zero_coexistence
        import verify_signed_zero_denial
        import verify_zero_coexistence

        for checker in (verify_zero_coexistence, verify_original_zero_coexistence, verify_signed_zero_denial):
            with self.subTest(checker=checker.__name__):
                repeat = checker.repeat_reports(checker.FOLDER)
                repeat['stock']['results'].pop()
                with patch.object(checker, 'repeat_reports', return_value=repeat):
                    with self.assertRaisesRegex(ValueError, 'profile|coverage'):
                        verify_routes(checker.verify)

    def test_historical_requalification_cannot_replace_a_fresh_capture(self):
        import verify_encrypted_zero_denial as checker

        path = checker.FOLDER / 'rust-d91aae8d.json.gz'
        records = json.loads(gzip.decompress(path.read_bytes()))
        with patch.object(checker, 'rust_reports', return_value=records):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
                checker.verify()
