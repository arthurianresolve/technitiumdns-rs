"""Protect producer links, dated campaign outcomes and historical review notes."""

import json
import unittest
from unittest.mock import patch

import evidence_index as index


class EvidenceIndexTests(unittest.TestCase):
    def test_published_pages_match_verifiers_and_replay(self):
        for page, expected in index.documents():
            with self.subTest(page=page):
                if page.read_text() != expected:
                    self.fail('Stale evidence. Run python3 -B tools/reference/evidence_index.py --write')

    def test_published_replay_uses_its_historical_campaign_registry(self):
        published = index.EVIDENCE / 'material-improvements/replay-c0a58dcd.json'
        report = json.loads(published.read_bytes())
        historical = json.loads(index.subprocess.check_output(
            ['git', 'show', f"{report['candidate']}:evidence/campaign-inputs.json"],
            cwd=index.ROOT, text=True))['campaigns']
        current = json.loads(index.REGISTRY.read_bytes())['campaigns']
        self.assertEqual(len(historical), 35)
        self.assertEqual(len(report['campaigns']), len(historical))
        self.assertEqual(len(current), 36)
        pages = dict(index.documents())
        self.assertIn('lists **36 campaigns**', pages[index.INDEX])
        self.assertIn('[S05 current-source requalification]', pages[index.INDEX])

    def test_selection_change_does_not_change_the_tested_revision(self):
        # A new producer may be selected before any new verification has run.
        reports = list(index.selected_reports())
        page = index.EVIDENCE / 's06/EXIT.md'
        before = dict(index.documents())[page]
        changed = [(label, path, 'abcdef12' if label == 'S06 routing and referrals' else commit)
                   for label, path, commit in reports]
        with patch.object(index, 'selected_reports', return_value=changed):
            after = dict(index.documents())[page]
        self.assertNotEqual(before, after)
        self.assertIn('from `abcdef12`', after)
        original = next(commit for label, _, commit in reports if label == 'S06 routing and referrals')
        self.assertEqual(after, before.replace(f'from `{original[:8]}`.', 'from `abcdef12`.', 1))

    def test_refresh_preserves_history_outside_markers(self):
        old = 'history\n<!-- replay status -->\nstale\n<!-- end replay status -->\nreview pending'
        self.assertEqual(index.replace_block(old, 'replay status', ['fresh']),
                         old.replace('stale', '\nfresh\n'))

    def test_missing_report_or_invalid_producer_cannot_be_published(self):
        for path, revision in ((index.EVIDENCE / 'missing.json', 'deadbeef'), (index.REGISTRY, 'unknown')):
            with self.subTest(path=path, revision=revision), self.assertRaises(ValueError):
                index.render(1, [('report', path, revision)])

    def test_missing_or_ambiguous_markers_fail_closed(self):
        start, end = '<!-- replay status -->', '<!-- end replay status -->'
        for text in ('', end + start, (start + end) * 2):
            with self.subTest(text=text), self.assertRaises(ValueError):
                index.replace_block(text, 'replay status', [])

    def test_input_freshness_is_independent_of_replay_success(self):
        rows = [{'id': 'a', 'inputs': 'unchanged_inputs', 'result': 'failed'},
                {'id': 'b', 'inputs': 'requalification_required', 'result': 'passed'}]
        report = {'schema': 1, 'candidate': 'a' * 40, 'campaigns': rows}
        self.assertEqual(index.replay_results(report, ['a', 'b']), {'a': 'failed', 'b': 'passed'})
        self.assertEqual(index.replay_label('failed', 'requalification_required'),
                         'failed (inputs require requalification)')
        self.assertEqual(index.replay_label('requalification_required', 'requalification_required'),
                         'requalification required')

    def test_unknown_input_status_is_rejected(self):
        report = {'schema': 1, 'candidate': 'a' * 40,
                  'campaigns': [{'id': 'a', 'inputs': 'maybe', 'result': 'passed'}]}
        with self.assertRaisesRegex(ValueError, 'input status'):
            index.replay_results(report, ['a'])

    def test_incomplete_duplicate_or_unknown_results_are_rejected(self):
        first = {'id': 'a', 'result': 'passed'}
        second = {'id': 'b', 'result': 'unqualified'}
        for rows in ([first], [first, second, first], [first, dict(second, id='c')],
                     [first, dict(second, result='skipped')]):
            report = {'schema': 1, 'candidate': 'a' * 40, 'campaigns': rows}
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                index.replay_results(report, ['a', 'b'])
