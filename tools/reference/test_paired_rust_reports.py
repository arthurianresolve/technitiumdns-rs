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
        self.path = self.folder / 'rust-608c18b5.json.gz'
        self.reports = {f'{role}-{pos}': {'build': {'role': role}} for role in ('stock', 'observer')
                        for pos in ('default', 'native')}

    def write(self):
        data = gzip.compress(json.dumps(self.reports).encode(), mtime=0)
        self.path.write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def load(self, digest, current=True):
        return candidates(self.folder, digest, require_current=current, positions=['default', 'native'])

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
