"""Challenge the original Q047 oracle and its frozen publication boundary."""

import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from compare_feed_transitions import controls, validate
import verify_feed_transitions as publication


class FeedTransitionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(publication.REPORT.read_bytes())

    def test_frozen_original_processes_and_all_assertions(self):
        result = publication.verify()
        self.assertEqual((result['variants'], result['original_processes'],
                          result['settings_readbacks'], result['marker_membership_checks']),
                         (10, 20, 116, 928))
        self.assertEqual(result['controls_rejected'], 15)

    def test_semantic_controls_reject_the_named_corruptions(self):
        self.assertEqual(controls(self.report), 15)

    def test_frozen_publication_cannot_be_replaced_with_self_consistent_data(self):
        report = copy.deepcopy(self.report)
        report['runs'][0]['processes'][0]['pid'] += 100000000
        # A fresh unique PID is semantically valid, but cannot rewrite this capture.
        validate(report)
        with TemporaryDirectory() as folder:
            changed = Path(folder) / 'report.json'
            changed.write_text(json.dumps(report, indent=2) + '\n')
            with self.assertRaisesRegex(ValueError, 'publication digest differs'):
                publication.verify(changed)

    def test_producer_drift_cannot_claim_current_applicability(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / next(iter(self.report['provenance']['source_sha256']))
            source.parent.mkdir(parents=True)
            source.write_text('changed producer\n')
            with patch.object(publication, 'ROOT', root):
                with self.assertRaisesRegex(ValueError, 'source differs'):
                    publication.verify()

    def test_cross_source_arrival_order_is_not_a_required_serial_schedule(self):
        report = copy.deepcopy(self.report)
        for run in report['runs']:
            rows = run['peer_requests']
            subject = [row for row in rows if row['source'] == 'subject']
            canary = [row for row in rows if row['source'] == 'canary']
            run['peer_requests'] = [row for pair in zip(canary, subject, strict=True) for row in pair]
        self.assertEqual(validate(report)['original_processes'], 20)

    def test_source_specific_validator_order_is_required(self):
        report = copy.deepcopy(self.report)
        rows = [row for row in report['runs'][0]['peer_requests'] if row['source'] == 'subject']
        rows[0]['validators'], rows[1]['validators'] = rows[1]['validators'], rows[0]['validators']
        with self.assertRaisesRegex(ValueError, 'HTTP work'):
            validate(report)

    def test_original_expectation_cannot_be_replaced_with_the_rust_outcome(self):
        report = copy.deepcopy(self.report)
        step = report['runs'][0]['steps'][5]
        step['allowed'] = []
        with self.assertRaisesRegex(ValueError, 'allowed differs'):
            validate(report)


if __name__ == '__main__':
    unittest.main()
