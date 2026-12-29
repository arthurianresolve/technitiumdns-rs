"""Historical checker execution cannot become current-runtime or approval credit."""

import json
from pathlib import Path
import unittest
from unittest.mock import patch

import reviewed_evidence
import runtime_source

ROOT = Path(__file__).resolve().parents[2]


class CheckerArchiveTests(unittest.TestCase):
    def test_pinned_run_remains_valid_when_current_runtime_changes(self):
        original = runtime_source.runtime_objects

        def changed(root, commit):
            value = original(root, commit)
            return dict(value, crates='0'*40) if commit == 'HEAD' else value

        with patch.object(runtime_source, 'runtime_objects', side_effect=changed):
            self.assertEqual(reviewed_evidence.verify_s03_checker_archive(ROOT), 1117)

    def test_changed_approval_credit_or_record_bytes_are_rejected(self):
        original = Path.read_bytes
        target = ROOT / 'evidence/s03/evidence-qualification-validation.json'
        for field, value in (('independent_review', 'approved'), ('accepted_pair_credit_delta', 1)):
            record = json.loads(original(target))
            record[field] = value

            def changed(path):
                return json.dumps(record).encode() if path == target else original(path)

            with self.subTest(field=field), patch.object(Path, 'read_bytes', changed):
                with self.assertRaisesRegex(ValueError, 'archived checker qualification changed'):
                    reviewed_evidence.verify_s03_checker_archive(ROOT)

    def test_manifest_tools_are_bound_to_the_actual_committed_producer(self):
        original = reviewed_evidence.subprocess.check_output

        def changed(command, **kwargs):
            result = original(command, **kwargs)
            return result+b'changed' if command[:2] == ['git', 'show'] else result

        with patch.object(reviewed_evidence.subprocess, 'check_output', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'archived checker tool source differs'):
                reviewed_evidence.verify_s03_checker_archive(ROOT)
