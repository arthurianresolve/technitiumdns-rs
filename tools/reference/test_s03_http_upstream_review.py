"""Reject forged DoH response outcomes, invocations and chunk accounting."""

from copy import deepcopy
import json
import unittest

from s03_http_upstream_cases import CASES, LARGE, expected, question, response
from s03_http_upstream_review import pairs, validate
from verify_current_transport import ROOT, GROUPS


def read(name):
    return json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())


class UpstreamHttpReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = read('map')
        cls.extensions = read('transport-extensions')
        cls.reports = {group: read(group) for group in GROUPS}
        cls.reports.update(http=read('http'), proxy=read('proxy'))
        cls.linked = read('linked')

    def check(self, report):
        return validate(ROOT, self.base, self.extensions, report, self.reports, self.linked)

    def test_exact_body_limits_and_header_cases(self):
        for case, size, declared in (('h1/maximum-body', 65535, b'65535'),
                                     ('h1/oversized-body', 65536, None)):
            packet = question(case)
            headers, body = response(case, packet)
            self.assertEqual(len(body), size)
            self.assertEqual(dict(headers).get(b'content-length'), declared)
            self.assertEqual(body[12:len(packet)], packet[12:])
            self.assertEqual(int.from_bytes(body[len(packet)+10:len(packet)+12], 'big'), size-len(packet)-12)
        headers, body = response('h2/age-duplicate', question('h2/age-duplicate'))
        self.assertEqual([v for k, v in headers if k == b'age'], [b'0', b'0'])
        self.assertEqual(len(body), 51)
        self.assertEqual(len(CASES), 35)

    def test_independent_response_and_client_expectations(self):
        for case, field, value in (('h2/age10', 'client', expected('h2/valid')['client']),
                                    ('h1/maximum-body', 'response_bytes', 65534),
                                    ('h2/valid', 'peer_question', '00'),
                                    ('h1/trailers', 'response_headers', []),
                                    ('h2/status', 'requests', 2)):
            for build in ('ordinary', 'outcome'):
                with self.subTest(case=case, field=field, build=build):
                    report = read('http-upstream')
                    report['trials'][1][case][build][field] = value
                    with self.assertRaises(ValueError):
                        self.check(report)

    def test_profiles_cannot_reuse_previous_suites(self):
        report = read('http-upstream')
        report['trials'][0]['h2/valid']['profile_sha256'] = self.reports['proxy']['trials'][0]['tcp/v2']['profile_sha256']
        with self.assertRaisesRegex(ValueError, 'profile reused'):
            self.check(report)

    def test_only_conserved_large_body_counts_may_vary(self):
        report = read('http-upstream')
        for case in LARGE:
            row = report['trials'][1][case]['extensions']
            row['36.0'][0] += 1
            row['37.0'][0] += 1
            row['47.0'][1] += 1
            row['47.0'][2] += 1
        self.assertTrue(self.check(report))
        self.assertEqual(len(pairs(self.extensions, report)), 15)

    def test_large_body_accounting_and_header_admission_are_required(self):
        for key, value in (('36.0', [1, 1, 1]), ('37.0', [1, 1, 1]), ('47.0', [1, 0, 1]),
                           ('38.0', [1, 0, 1]), ('48.0', [1, 0, 1])):
            with self.subTest(slot=key):
                report = read('http-upstream')
                report['trials'][1]['h1/maximum-body']['extensions'][key] = value
                with self.assertRaises(ValueError):
                    self.check(report)
        report = read('http-upstream')
        for trial in report['trials']:
            trial['h1/oversized-body']['extensions']['48.0'] = [0, 1, 1]
        with self.assertRaisesRegex(ValueError, 'finish_wire'):
            self.check(report)

    def test_ordinary_cases_and_other_counters_still_repeat(self):
        for case, key in (('h1/valid', '36.0'), ('h1/maximum-body', '38.0')):
            report = read('http-upstream')
            report['trials'][1][case]['extensions'][key][0] += 1
            with self.subTest(case=case), self.assertRaises(ValueError):
                self.check(report)

    def test_every_pair_requires_its_specific_trace(self):
        original = read('http-upstream')
        actual = pairs(self.extensions, original)
        self.assertEqual(len(actual), 15)
        for key in actual:
            report = deepcopy(original)
            for row in report['trials'][1].values():
                if key in row['extensions']:
                    row['extensions'][key] = [1, 1, 1]
            with self.subTest(slot=key), self.assertRaises(ValueError):
                pairs(self.extensions, report)

    def test_http2_length_failure_cannot_borrow_http1_evidence(self):
        report = read('http-upstream')
        for trial in report['trials']:
            self.assertNotIn('38.0', trial['h2/huge-length']['extensions'])
            self.assertEqual(trial['h1/huge-length']['extensions']['43.0'], [1, 0, 1])
        for trial in report['trials']:
            trial['h1/huge-length']['extensions']['43.0'] = [0, 1, 1]
        with self.assertRaisesRegex(ValueError, '43.0'):
            pairs(self.extensions, report)
