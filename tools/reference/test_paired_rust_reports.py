"""Mutation checks for role-specific, source-qualified Rust report selection."""

import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from paired_rust_reports import candidates


class CandidateReportTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name)
        self.archive = self.folder / 'rust-608c18b5.json.gz'
        self.archive.write_bytes(gzip.compress(b'{}', mtime=0))
        self.path = self.folder / 'rust-d91aae8d.json.gz'
        self.reports = {f'{role}-{pos}': {'build': {'role': role}} for role in ('stock', 'observer')
                        for pos in ('default', 'native')}

    def write(self):
        data = gzip.compress(json.dumps(self.reports).encode(), mtime=0)
        self.path.write_bytes(data)
        return {'608c18b5': hashlib.sha256(self.archive.read_bytes()).hexdigest(),
                'd91aae8d': hashlib.sha256(data).hexdigest()}

    def load(self, digests, current=True):
        return candidates(self.folder, digests, require_current=current, positions=['default', 'native'])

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

    def test_current_capture_cannot_fall_back_to_archive(self):
        digests = self.write()
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.load(digests)
        del digests['d91aae8d']
        with self.assertRaisesRegex(ValueError, 'revisions differ'):
            self.load(digests)

    def test_swapping_pinned_files_cannot_select_the_previous_capture(self):
        digests = self.write()
        previous, current = self.archive.read_bytes(), self.path.read_bytes()
        self.archive.write_bytes(current)
        self.path.write_bytes(previous)
        with self.assertRaisesRegex(ValueError, 'digest differs at 608c18b5'):
            self.load(digests)
