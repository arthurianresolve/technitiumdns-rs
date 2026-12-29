"""Challenge timer-enabled Q047 observations and their publication identity."""

import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from compare_feed_automatic import controls, validate
import verify_feed_automatic as publication
import verify_feed_transitions as manual


class AutomaticFeedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(publication.REPORT.read_bytes())

    def test_frozen_original_processes_and_all_assertions(self):
        result = publication.verify()
        self.assertEqual((result['variants'], result['original_processes'],
                          result['settings_readbacks'], result['marker_membership_checks'],
                          result['http_requests'], result['controls_rejected']),
                         (10, 20, 126, 1008, 100, 12))

    def test_named_semantic_controls(self):
        self.assertEqual(controls(self.report), 12)

    def test_manual_and_automatic_captures_use_forty_distinct_processes(self):
        reports = [json.loads(manual.REPORT.read_bytes()), self.report]
        pids = [p['pid'] for report in reports for run in report['runs'] for p in run['processes']]
        self.assertEqual(len(pids), 40)
        self.assertEqual(len(set(pids)), 40)

    def test_disabled_readback_bounds_keep_the_completed_state_mandatory(self):
        for blocked in (['old', 'canary'], ['canary']):
            report = copy.deepcopy(self.report)
            report['runs'][4]['steps'][3]['blocked'] = blocked
            validate(report)
        report['runs'][4]['steps'][4]['blocked'] = ['old', 'canary']
        with self.assertRaisesRegex(ValueError, 'blocked membership'):
            validate(report)

    def test_manual_priming_cannot_stand_in_for_the_startup_timer(self):
        report = copy.deepcopy(self.report)
        report['runs'][0]['steps'][1]['command'] = 'refresh'
        with self.assertRaisesRegex(ValueError, 'command differs'):
            validate(report)

    def test_http_source_order_remains_mandatory(self):
        report = copy.deepcopy(self.report)
        requests = [r for r in report['runs'][0]['peer_requests'] if r['source'] == 'subject']
        requests[0]['validators'], requests[1]['validators'] = requests[1]['validators'], requests[0]['validators']
        with self.assertRaisesRegex(ValueError, 'HTTP work'):
            validate(report)

    def test_self_consistent_replacement_does_not_replace_the_frozen_capture(self):
        report = copy.deepcopy(self.report)
        report['runs'][0]['processes'][0]['pid'] += 100000000
        validate(report)
        with TemporaryDirectory() as folder:
            path = Path(folder) / 'changed.json'
            path.write_text(json.dumps(report, indent=2) + '\n')
            with self.assertRaisesRegex(ValueError, 'publication digest differs'):
                publication.verify(path)

    def test_producer_drift_invalidates_current_applicability(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / next(iter(self.report['provenance']['source_sha256']))
            source.parent.mkdir(parents=True)
            source.write_text('changed producer\n')
            with patch.object(publication, 'ROOT', root):
                with self.assertRaisesRegex(ValueError, 'source differs'):
                    publication.verify()


if __name__ == '__main__':
    unittest.main()
