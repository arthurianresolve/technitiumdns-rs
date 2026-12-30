"""Catch stale producer links in the offline reference test job."""

import unittest
from unittest.mock import patch

import evidence_index as index


class EvidenceIndexTests(unittest.TestCase):
    def test_selected_reports_match_verifiers_and_registry(self):
        text = index.INDEX.read_text()
        if text != index.updated(text):
            self.fail('Stale report selection. Run python3 -B tools/reference/evidence_index.py --write')

    def test_refresh_preserves_history_and_detects_a_changed_producer(self):
        report = [('comparison', index.REGISTRY, '12345678' * 5)]
        old = 'history\n' + index.render(1, report) + '\nreview pending'
        with patch.object(index, 'selected_reports', return_value=[('comparison', index.REGISTRY, 'abcdef12')]):
            new = index.updated(old)
        self.assertIn('`abcdef12`', new)
        self.assertNotIn('`12345678`', new)
        self.assertTrue(new.startswith('history\n'))
        self.assertTrue(new.endswith('\nreview pending'))

    def test_missing_report_or_invalid_producer_cannot_be_published(self):
        for path, revision in ((index.EVIDENCE / 'missing.json', 'deadbeef'), (index.REGISTRY, 'unknown')):
            with self.subTest(path=path, revision=revision), self.assertRaises(ValueError):
                index.render(1, [('report', path, revision)])

    def test_missing_or_ambiguous_markers_fail_closed(self):
        for text in ('', index.END + index.START, (index.START + index.END) * 2):
            with self.subTest(text=text), self.assertRaises(ValueError):
                index.updated(text)
