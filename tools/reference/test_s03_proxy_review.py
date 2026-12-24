"""Reject altered PROXY observations and unsupported independence claims."""

from copy import deepcopy
import ipaddress
import json
import unittest

from s03_proxy_cases import header, rules, SIGNATURE
from s03_proxy_review import pairs, validate
from verify_current_transport import GROUPS
from archived_s03_fixture import archived_root


ROOT = archived_root()


def read(name):
    return json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())


class ProxyReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = read('map')
        cls.extensions = read('transport-extensions')
        cls.reports = {group: read(group) for group in GROUPS}
        cls.reports['http'] = read('http')
        cls.linked = read('linked')

    def check(self, report):
        return validate(ROOT, self.base, self.extensions, report, self.reports, self.linked)

    def pairs(self, report):
        return pairs(ROOT, self.extensions, report, read('proxy-fields'))

    def test_header_inputs_preserve_each_non_target(self):
        normal = header('tcp/v2')
        for kind, index in (('signature', 0), ('command', 12), ('length', 15)):
            packet = header('tcp/' + kind)
            self.assertEqual(len(packet), len(normal))
            self.assertEqual([i for i, (a, b) in enumerate(zip(normal, packet)) if a != b], [index])
        self.assertEqual(normal[:12], SIGNATURE)
        self.assertEqual(normal[12:16], bytes.fromhex('2111000c'))
        first, second = rules('rule/wide-mapped')[0], rules('rule/mapped')[0]
        self.assertEqual(first.split('/')[0], second.split('/')[0])
        self.assertEqual(ipaddress.ip_interface(first).ip.ipv4_mapped, ipaddress.ip_address('127.0.0.1'))
        self.assertEqual(len(rules('rule/limit')), 255)
        self.assertEqual(len(rules('rule/many')), 256)
        self.assertEqual(rules('rule/none'), [])

    def test_rejection_and_success_are_checked_on_both_builds(self):
        for case in ('tcp/v2', 'tcp/signature', 'udp/untrusted', 'rule/many'):
            for build in ('outcome', 'ordinary'):
                with self.subTest(case=case, build=build):
                    report = read('proxy')
                    report['trials'][1][case][build]['client'] = '00'
                    with self.assertRaises(ValueError):
                        self.check(report)

    def test_only_the_zero_rule_startup_case_can_have_an_empty_export(self):
        report = read('proxy')
        self.assertTrue(self.check(report))
        for trial in report['trials']:
            self.assertEqual(trial['rule/none']['extensions'], {})
            self.assertTrue(trial['rule/none']['counts'])
            trial['tcp/v2']['extensions'] = {}
        with self.assertRaisesRegex(ValueError, 'invalid branch slot'):
            self.check(report)

    def test_profiles_cannot_reuse_the_http_suite(self):
        report = read('proxy')
        report['trials'][0]['tcp/v2']['profile_sha256'] = self.reports['http']['trials'][0]['h2/get']['profile_sha256']
        with self.assertRaisesRegex(ValueError, 'profile reused'):
            self.check(report)

    def test_every_trace_is_required_in_both_trials(self):
        original = read('proxy')
        actual = self.pairs(original)
        self.assertEqual(len(actual), 19)
        self.assertNotIn('71.0', actual)
        self.assertIn('81.0', actual)
        self.assertIn('82.0', actual)
        for key in actual:
            report = deepcopy(original)
            for row in report['trials'][1].values():
                if key in row['extensions']:
                    row['extensions'][key] = [1, 1, 2]
            with self.subTest(slot=key), self.assertRaisesRegex(ValueError, 'trace'):
                self.pairs(report)

    def test_a_skipped_condition_cannot_receive_an_evaluation(self):
        for case, key in (('rule/wide-mapped', '73.0'), ('rule/unspecified', '75.0'),
                          ('tcp/signature', '85.0'), ('tcp/unspecified', '90.0')):
            with self.subTest(case=case):
                report = read('proxy')
                report['trials'][0][case]['extensions'][key] = [0, 1, 1]
                with self.assertRaisesRegex(ValueError, 'trace'):
                    self.pairs(report)
