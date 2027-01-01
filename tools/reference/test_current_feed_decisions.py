"""Current S04 feed observations must belong to this daemon and branch map."""
import copy
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import s03_cohort
import verify_feed_decisions as feed_decisions
from runtime_test_fixture import CACHE, checkout
from verify_feed_decisions import is_refresh_source, refresh_spans, validate_current


ROOT = checkout(CACHE)


class CurrentFeedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        inventory = s03_cohort.ROOT / 'evidence/s03/current-refresh-68dc24e0/inventory.json.gz'
        cls.enterClassContext(patch.object(s03_cohort, 'INVENTORY', inventory))
        cls.report = json.loads((ROOT / 'evidence/s04/feed-status/decisions-68dc24e0.json').read_bytes())

    def test_recorded_feed_trials(self):
        validate_current(ROOT, self.report)

    def test_feed_producer_revision_is_separate_from_daemon_revision(self):
        report = copy.deepcopy(self.report)
        inventory = json.loads(gzip.decompress(s03_cohort.INVENTORY.read_bytes()))
        daemon_commit = inventory['build']['source_commit']
        producer_commit = subprocess.check_output(
            ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        self.assertNotEqual(producer_commit, daemon_commit)
        report['producer_commit'] = producer_commit
        for field, path in (
                ('collector_sha256', ROOT / 'tools/decision-coverage/s04_feed.py'),
                ('inputs_sha256', ROOT / 'tools/reference/verify_feed_decisions.py')):
            content = subprocess.check_output(['git', 'show', f'{producer_commit}:{path.relative_to(ROOT)}'],
                                              cwd=ROOT)
            report[field] = hashlib.sha256(content).hexdigest()
        validate_current(ROOT, report, require_current=False)

    def test_current_source_credit_requires_matching_producer_inputs(self):
        report = copy.deepcopy(self.report)
        for field, path in (
                ('source_sha256', ROOT / 'crates/tdns-policy/src/refresh.rs'),
                ('collector_sha256', ROOT / 'tools/decision-coverage/s04_feed.py'),
                ('inputs_sha256', ROOT / 'tools/reference/verify_feed_decisions.py')):
            report[field] = hashlib.sha256(path.read_bytes()).hexdigest()
        with patch.object(feed_decisions, 'validate_current', return_value=True) as strict:
            self.assertTrue(feed_decisions.current_source_matches(ROOT, report))
        strict.assert_called_once_with(ROOT, report, require_current=False)

        report['collector_sha256'] = '0' * 64
        with patch.object(feed_decisions, 'validate_current', return_value=True) as strict:
            self.assertFalse(feed_decisions.current_source_matches(ROOT, report))
        strict.assert_called_once_with(ROOT, report, require_current=False)

    def test_operand_positions_follow_the_source_and_must_be_unique(self):
        source = ROOT / 'crates/tdns-policy/src/refresh.rs'
        original = source.read_bytes()
        with TemporaryDirectory() as folder:
            shifted = Path(folder) / 'refresh.rs'
            shifted.write_bytes(b'\n' + original)
            self.assertEqual(refresh_spans(shifted), [
                [start + 1, left, end + 1, right] for start, left, end, right in refresh_spans(source)])
            for replacement in (b'false', b'!feed.is_empty() && !feed.is_empty()'):
                with self.subTest(replacement=replacement):
                    shifted.write_bytes(original.replace(b'!feed.is_empty()', replacement))
                    with self.assertRaisesRegex(ValueError, 'missing or ambiguous'):
                        refresh_spans(shifted)

    def test_compiled_refresh_source_matches_different_checkout_roots(self):
        self.assertTrue(is_refresh_source(
            '/home/runner/work/technitiumdns-rs/technitiumdns-rs/crates/tdns-policy/src/refresh.rs'))
        self.assertTrue(is_refresh_source(
            '/tmp/checkout/crates/tdns-policy/src/refresh.rs'))
        self.assertFalse(is_refresh_source('/tmp/checkout/vendor/tdns-policy/src/refresh.rs'))
        self.assertFalse(is_refresh_source('/tmp/checkout/crates/tdns-policy/src/other.rs'))

    def test_consistent_but_unmeasured_symbol_is_rejected(self):
        report = copy.deepcopy(self.report)
        for trial in report['trials']:
            for row in trial.values():
                row['occurrence'] += '_other'
        with self.assertRaisesRegex(ValueError, 'compiled daemon inventory'):
            validate_current(ROOT, report)

    def test_archived_daemon_cannot_supply_current_observations(self):
        for name in ('decisions.json', 'decisions-06127c1f.json', 'decisions-13a8b0b8.json',
                     'decisions-d91aae8d.json', 'decisions-a7330b6f.json'):
            with self.subTest(name=name):
                report = json.loads((ROOT / 'evidence/s04/feed-status' / name).read_bytes())
                with self.assertRaisesRegex(ValueError, 'feed daemon'):
                    validate_current(ROOT, report)
