"""Current S04 feed observations must belong to this daemon and branch map."""
import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import s03_cohort
from runtime_test_fixture import CACHE, checkout
from verify_feed_decisions import refresh_spans, validate_current


ROOT = checkout(CACHE)


class CurrentFeedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        inventory = s03_cohort.ROOT / 'evidence/s03/current-refresh-68dc24e0/inventory.json.gz'
        cls.enterClassContext(patch.object(s03_cohort, 'INVENTORY', inventory))
        cls.report = json.loads((ROOT / 'evidence/s04/feed-status/decisions-68dc24e0.json').read_bytes())

    def test_recorded_feed_trials(self):
        validate_current(ROOT, self.report)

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
