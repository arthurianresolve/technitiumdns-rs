"""Current S04 feed observations must belong to this daemon and branch map."""
import copy
import json
from pathlib import Path
import unittest

from verify_feed_decisions import validate_current


ROOT = Path(__file__).resolve().parents[2]


class CurrentFeedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((ROOT / 'evidence/s04/feed-status/decisions-13a8b0b8.json').read_bytes())

    def test_recorded_feed_trials(self):
        validate_current(ROOT, self.report)

    def test_consistent_but_unmeasured_symbol_is_rejected(self):
        report = copy.deepcopy(self.report)
        for trial in report['trials']:
            for row in trial.values():
                row['occurrence'] += '_other'
        with self.assertRaisesRegex(ValueError, 'compiled daemon inventory'):
            validate_current(ROOT, report)

    def test_archived_daemon_cannot_supply_current_observations(self):
        report = json.loads((ROOT / 'evidence/s04/feed-status/decisions.json').read_bytes())
        with self.assertRaisesRegex(ValueError, 'feed daemon'):
            validate_current(ROOT, report)
