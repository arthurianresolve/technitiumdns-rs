"""Check durable follow-up run summaries preserve stale and failure states."""

import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

import verify_s05_followups as followups


class FollowupReportTests(unittest.TestCase):
    def test_report_keeps_current_stale_and_failure_states_distinct(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            report_path = root / 'evidence/s05/followup-test.json'
            report_path.parent.mkdir(parents=True)
            results = iter((
                ('passed', ['PASS first']),
                ('stale', ['STALE second runtime differs', 'ARCHIVE PASS second']),
                ('failed', ['FAIL third AssertionError changed']),
            ))
            checks = tuple((type(name, (), {}), '') for name in ('first', 'second', 'third'))
            with (patch.object(followups, 'ROOT', root),
                  patch.object(followups, 'CHECKS', checks),
                  patch.object(followups, '_results', return_value=results),
                  patch.object(followups, 'verifier_sources', return_value=[
                      {'path': 'tools/reference/check.py', 'sha256': 'a' * 64}]),
                  patch.object(followups.subprocess, 'check_output', return_value='c' * 40),
                  redirect_stdout(StringIO())):
                status = followups.diagnose(jobs=1, report_path=report_path)
            report = json.loads(report_path.read_bytes())
            self.assertEqual(status, 1)
            self.assertEqual(report['counts'], dict(registered_checks=3, current_passed=1,
                                                    requalification_required=1, failed=1))
            self.assertEqual([row['status'] for row in report['checks']],
                             ['current_pass', 'requalification_required', 'failed'])
            self.assertEqual(report['checks'][1]['archive_status'], 'passed')
            self.assertIsNone(report['checks'][2]['archive_status'])

    def test_report_path_cannot_escape_repository_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch.object(followups, 'ROOT', root), patch.object(followups, 'CHECKS', ()), \
                    redirect_stdout(StringIO()), self.assertRaisesRegex(ValueError, 'inside the repository'):
                followups.diagnose(report_path=root.parent / 'outside.json')

    def test_existing_report_destination_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            report_path = root / 'evidence/s05/followup-existing.json'
            report_path.parent.mkdir(parents=True)
            report_path.write_text('preserve me')
            with patch.object(followups, 'ROOT', root), redirect_stdout(StringIO()), \
                    self.assertRaisesRegex(ValueError, 'destination already exists'):
                followups.diagnose(report_path=report_path)
            self.assertEqual(report_path.read_text(), 'preserve me')

    def test_candidate_change_during_replay_prevents_report_publication(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            report_path = root / 'evidence/s05/followup-race.json'
            report_path.parent.mkdir(parents=True)
            sources = [{'path': 'tools/reference/check.py', 'sha256': 'a' * 64}]
            with (patch.object(followups, 'ROOT', root),
                  patch.object(followups, 'CHECKS', ()),
                  patch.object(followups, '_results', return_value=iter(())),
                  patch.object(followups, 'verifier_sources', return_value=sources),
                  patch.object(followups.subprocess, 'check_output', side_effect=('c' * 40, 'd' * 40)),
                  redirect_stdout(StringIO()),
                  self.assertRaisesRegex(ValueError, 'changed during S05 replay')):
                followups.diagnose(report_path=report_path)
            self.assertFalse(report_path.exists())


if __name__ == '__main__':
    unittest.main()
