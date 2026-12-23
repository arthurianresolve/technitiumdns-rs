"""Reject wrong bind errors, retry invocations and transferred profiles."""

import importlib.util
import json
import sys
import unittest

from s03_bind_cases import expected
from s03_bind_review import pairs, validate
from verify_current_transport import ROOT, GROUPS


def read(name):
    return json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())


class BindReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base, cls.extensions, cls.linked = (read(name) for name in ('map', 'transport-extensions', 'linked'))
        cls.reports = {group: read(group) for group in (*GROUPS, 'http', 'proxy', 'http-upstream')}

    def check(self, report):
        return validate(ROOT, self.base, self.extensions, report, self.reports, self.linked)

    def test_independent_attempts_and_application_outcomes(self):
        for case, field, value in (('ephemeral/exhausted', 'attempts', expected('ephemeral/recovered')['attempts']),
                                    ('fixed/collision', 'requested_port', 0),
                                    ('ephemeral/denied', 'stderr', ''),
                                    ('ephemeral/recovered', 'client', None),
                                    ('ephemeral/exhausted', 'dns_ready', True)):
            for build in ('ordinary', 'outcome'):
                report = read('bind')
                report['trials'][1][case][build][field] = value
                with self.subTest(case=case, field=field, build=build), self.assertRaises(ValueError):
                    self.check(report)

    def test_reports_require_the_original_injector_and_inputs(self):
        for mutation in ('version', 'input', 'profile'):
            report = read('bind')
            if mutation == 'version':
                report['strace'] = 'strace -- version 6.14'
            elif mutation == 'input':
                report['inputs'].pop('tools/reference/s03_bind_cases.py')
            else:
                report['trials'][0]['ephemeral/recovered']['profile_sha256'] = self.reports['http-upstream']['trials'][0]['h2/valid']['profile_sha256']
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(report)

    def test_pairs_require_each_target_and_both_trials(self):
        original = read('bind')
        self.assertEqual(len(pairs(self.extensions, original)), 3)
        self.assertTrue(self.check(original))
        for trial in range(2):
            for case, key in (('fixed/collision', '64.0'), ('ephemeral/denied', '65.0'),
                               ('ephemeral/exhausted', '66.0'), ('ephemeral/recovered', '66.0')):
                report = read('bind')
                report['trials'][trial][case]['extensions'][key] = [1, 1, 1]
                with self.subTest(trial=trial, case=case, key=key), self.assertRaisesRegex(ValueError, 'invocation'):
                    pairs(self.extensions, report)

    def test_budget_pair_requires_the_sixteenth_failure(self):
        for values in ([[15, 0, 1], [15, 0, 1], [14, 1, 1]],
                       [[17, 0, 1], [17, 0, 1], [15, 2, 1]]):
            report = read('bind')
            for trial in report['trials']:
                trial['ephemeral/exhausted']['extensions'].update(zip(('64.0', '65.0', '66.0'), values, strict=True))
            with self.subTest(values=values), self.assertRaisesRegex(ValueError, 'invocation'):
                pairs(self.extensions, report)

    def test_trace_requires_udp_injection_after_selected_tcp_bind(self):
        # Importing the collector must not change later tests' search paths.
        saved = sys.path[:]
        try:
            sys.path.insert(0, str(ROOT / 'tools/decision-coverage'))
            spec = importlib.util.spec_from_file_location('bind_collector', ROOT / 'tools/decision-coverage/s03_bind.py')
            collector = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(collector)
        finally:
            sys.path[:] = saved
        trace = '\n'.join((
            'socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 9',
            'bind(9, {sa_family=AF_INET, sin_port=htons(0), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
            'socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 10',
            'bind(10, {sa_family=AF_INET, sin_port=htons(0), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
            'getsockname(10, {sa_family=AF_INET, sin_port=htons(53000), sin_addr=inet_addr("127.0.0.1")}, [128 => 16]) = 0',
            'socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 11',
            'bind(11, {sa_family=AF_INET, sin_port=htons(53000), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 EADDRINUSE (Address already in use) (INJECTED)',
        ))
        self.assertEqual(collector.bindings(trace), [dict(tcp_port=0, udp_matches_tcp=True, error='EADDRINUSE')])
        for before, after in (('bind(11, {sa_family=AF_INET, sin_port=htons(53000)',
                               'bind(11, {sa_family=AF_INET, sin_port=htons(53001)'),
                              ('SOCK_DGRAM', 'SOCK_STREAM'), (' (INJECTED)', ''),
                              ('bind(10,', 'bind(12,'), ('bind(9,', 'bind(12,')):
            with self.subTest(change=before), self.assertRaises(ValueError):
                collector.bindings(trace.replace(before, after))
