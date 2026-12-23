"""Reject altered HTTP observations and incorrect condition attribution."""

from copy import deepcopy
import base64
import json
import unittest

from s03_http_review import pairs, validate
from s03_http_cases import request
from verify_current_transport import ROOT, GROUPS


def read(name):
    return json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())


class HttpReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = read('map')
        cls.extensions = read('transport-extensions')
        cls.reports = {group: read(group) for group in GROUPS}
        cls.linked = read('linked')

    def check(self, report):
        return validate(ROOT, self.base, self.extensions, report, self.reports, self.linked)

    def test_size_boundaries_and_declared_body_are_exact(self):
        for proto in ('h2', 'h3'):
            for kind, size in (('get-short', 11), ('get-minimum', 12), ('get-maximum', 4096), ('decoded-limit', 4097)):
                headers, chunks = request(proto + '/' + kind)
                value = dict(headers)[b':path'].split(b'dns=')[1]
                self.assertEqual(len(base64.urlsafe_b64decode(value + b'=' * (-len(value) % 4))), size)
                self.assertFalse(chunks)
            for kind, size in (('post-short', 11), ('post-minimum', 12), ('post-maximum', 4096),
                               ('post-limit', 4097), ('declared-limit', 4097)):
                headers, chunks = request(proto + '/' + kind)
                self.assertEqual(sum(map(len, chunks)), size)
                if kind == 'declared-limit':
                    self.assertEqual(dict(headers)[b'content-length'], b'4097')
            headers, _ = request(proto + '/encoded-limit')
            self.assertEqual(len(dict(headers)[b':path'].split(b'dns=')[1]), 5465)

    def test_application_checks_cover_status_headers_and_body_on_both_builds(self):
        for field in ('status', 'headers', 'body', 'ordinary'):
            with self.subTest(field=field):
                report = read('http')
                row = report['trials'][1]['h3/method']
                if field == 'status':
                    row['outcome']['status'] = 200
                elif field == 'headers':
                    del row['outcome']['headers']['allow']
                elif field == 'body':
                    row['outcome']['body'] = '00'
                else:
                    row['ordinary']['headers']['content-length'] = '1'
                with self.assertRaises(ValueError):
                    self.check(report)

    def test_cancellation_requires_the_recorded_reset_and_driver_acknowledgment(self):
        for field, value in (('reset', 7), ('ping', False), ('body', '00')):
            for build in ('ordinary', 'outcome'):
                with self.subTest(field=field, build=build):
                    report = read('http')
                    report['trials'][0]['h2/reset-write'][build][field] = value
                    with self.assertRaises(ValueError):
                        self.check(report)

    def test_profile_identity_and_repeated_occurrences_are_required(self):
        for mutation in ('map', 'extensions', 'reuse', 'repeat', 'ordinary', 'counts'):
            with self.subTest(mutation=mutation):
                report = read('http')
                row = report['trials'][1]['h2/get']
                if mutation == 'map':
                    report['map_sha256'] = '0' * 64
                elif mutation == 'extensions':
                    report['extensions_sha256'] = '0' * 64
                elif mutation == 'reuse':
                    row['profile_sha256'] = self.reports['matrix']['trials'][0]['plain']['profile_sha256']
                elif mutation == 'repeat':
                    row['extensions']['1.0'] = [1, 0, 1]
                elif mutation == 'ordinary':
                    report['ordinary_sha256'] = '0' * 64
                else:
                    next(iter(row['counts'].values()))[0] = True
                with self.assertRaises(ValueError):
                    self.check(report)

    def test_counterless_occurrence_never_receives_an_observation(self):
        report = read('http')
        for trial in report['trials']:
            trial['h2/get']['counts']['3.0'] = [0, 0, 1]
        with self.assertRaisesRegex(ValueError, 'counterless'):
            self.check(report)

    def test_every_pair_requires_its_two_specific_evaluations(self):
        original = read('http')
        actual = pairs(self.extensions, original)
        self.assertEqual(len(actual), 20)
        for key in actual:
            report = deepcopy(original)
            for row in report['trials'][1].values():
                if key in row['extensions']:
                    row['extensions'][key] = [1, 1, 2]
            with self.subTest(slot=key), self.assertRaisesRegex(ValueError, 'invocation'):
                pairs(self.extensions, report)

    def test_protocol_copies_cannot_share_credit(self):
        report = read('http')
        for trial in report['trials']:
            trial['h3/duplicate']['extensions']['2.1'] = [0, 1, 1]
            trial['h3/duplicate']['extensions']['2.0'] = [1, 0, 1]
        with self.assertRaisesRegex(ValueError, '2.1'):
            pairs(self.extensions, report)

    def test_write_loop_pairs_require_completed_invocation_accounting(self):
        for case, key, value in (('h2/get', '18.0', [0, 1, 1]), ('h2/post', '19.0', [1, 0, 1]),
                                  ('h3/get', '20.0', [4, 4, 8]), ('h3/post', '21.0', [5, 2, 7]),
                                  ('h3/get', '22.0', [1, 4, 7]), ('h3/post', '23.0', [1, 2, 3])):
            report = read('http')
            for trial in report['trials']:
                trial[case]['extensions'][key] = value
            with self.subTest(case=case, key=key), self.assertRaisesRegex(ValueError, 'invocation'):
                pairs(self.extensions, report)
