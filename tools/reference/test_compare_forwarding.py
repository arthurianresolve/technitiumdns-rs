import copy
import json
import unittest

from compare import ROOT
from compare_forwarding import compare


class ForwardingComparatorTests(unittest.TestCase):
    def setUp(self):
        self.inputs, self.reference, (self.first, self.second) = self.fixture('forwarding-adguard-schemes')

    def fixture(self, name):
        fixtures = ROOT / 'evidence/s04'
        inputs = json.loads((fixtures / f'{name}-inputs.json').read_text())
        reference = json.loads((fixtures / f'{name}-reference.json').read_text())
        first = (dict(reference['provenance'], process=1), reference['observations'])
        second = (dict(reference['provenance'], process=2), copy.deepcopy(first[1]))
        return inputs, reference, (first, second)

    def probe(self, capture, snapshot='h3-omitted'):
        return next(row for row in capture[1] if row['snapshot'] == snapshot and row['id'] == 'probe')

    def test_pinned_observations_pass(self):
        self.assertEqual(compare(self.first, self.second, self.inputs)['impact'], self.reference['impact'])

    def test_rejects_wrong_protocol_on_h3_endpoint_in_both_captures(self):
        for capture in (self.first, self.second):
            self.probe(capture)['routes'][0]['protocol'] = 'Tcp'
        with self.assertRaisesRegex(ValueError, 'H3 endpoint requires the HTTPS discriminator'):
            compare(self.first, self.second, self.inputs)

    def test_rejects_rewritten_h3_endpoint_in_both_captures(self):
        for snapshot, endpoint in (
            ('h3-omitted', 'h3://example.test:443/dns-query'),
            ('h3-explicit', 'h3://example.test/dns-query'),
        ):
            with self.subTest(snapshot=snapshot):
                captures = copy.deepcopy((self.first, self.second))
                for capture in captures:
                    self.probe(capture, snapshot)['routes'][0]['forwarder'] = endpoint
                with self.assertRaisesRegex(ValueError, 'H3 endpoint spelling differs'):
                    compare(*captures, self.inputs)

    def test_rejects_rewritten_h3_scheme_in_both_captures(self):
        for fixture, snapshot, query in (
            ('forwarding-adguard-schemes', 'h3-omitted', 'probe'),
            ('forwarding-adguard-schemes', 'h3-uppercase', 'probe'),
            ('forwarding-adguard', 'formats', 'h3'),
        ):
            with self.subTest(fixture=fixture, snapshot=snapshot):
                inputs, _, captures = self.fixture(fixture)
                for _, rows in captures:
                    route = next(row for row in rows if (row['snapshot'], row['id']) == (snapshot, query))['routes'][0]
                    self.assertTrue(route['forwarder'].startswith('h3://'))
                    route['forwarder'] = route['forwarder'].replace('h3://', 'https://', 1)
                with self.assertRaisesRegex(ValueError, 'H3 endpoint scheme differs'):
                    compare(*captures, inputs)

    def test_rejects_changed_h3_path_in_both_captures(self):
        for fixture in ('forwarding-adguard', 'forwarding-adguard-schemes'):
            inputs, _, baseline = self.fixture(fixture)
            h3_queries = [(row['snapshot'], row['id']) for row in baseline[0][1]
                          if any(route['forwarder'].startswith('h3://') for route in row['routes'] or ())]
            self.assertTrue(h3_queries)
            for snapshot, query in h3_queries:
                with self.subTest(fixture=fixture, snapshot=snapshot, query=query):
                    captures = copy.deepcopy(baseline)
                    for _, rows in captures:
                        row = next(row for row in rows if (row['snapshot'], row['id']) == (snapshot, query))
                        route = next(route for route in row['routes'] if route['forwarder'].startswith('h3://'))
                        route['forwarder'] += '-changed'
                    with self.assertRaisesRegex(ValueError, 'H3 endpoint spelling differs'):
                        compare(*captures, inputs)

    def test_rejects_numeric_dnssec_validation_in_either_capture(self):
        inputs, _, baseline = self.fixture('forwarding')
        for changed in ((0,), (1,), (0, 1)):
            for flag in (False, True):
                for numeric in (int(flag), float(flag)):
                    with self.subTest(changed=changed, flag=flag, type=type(numeric)):
                        captures = copy.deepcopy(baseline)
                        for index in changed:
                            route = next(route for row in captures[index][1] for route in (row['routes'] or ())
                                         if route['validation'] is flag)
                            route['validation'] = numeric
                        with self.assertRaisesRegex(ValueError, 'route DNSSEC validation must be a boolean'):
                            compare(*captures, inputs)

    def test_rejects_numeric_file_load_status_in_either_capture(self):
        for index in (0, 1):
            for snapshot, values in (('unicode-bare', (1, 1.0)), ('bare-ip-bootstrap', (0, 0.0))):
                for value in values:
                    with self.subTest(capture=index, snapshot=snapshot, value=value):
                        captures = copy.deepcopy((self.first, self.second))
                        self.probe(captures[index], snapshot)['file_loads'][0]['loaded'] = value
                        with self.assertRaisesRegex(ValueError, 'file load status must be a boolean'):
                            compare(*captures, self.inputs)

    def test_rejects_non_integer_probe_count_in_either_capture(self):
        for index in (0, 1):
            for value in (True, 1.0):
                with self.subTest(capture=index, value=value):
                    captures = copy.deepcopy((self.first, self.second))
                    self.probe(captures[index])['local_checks'] = value
                    with self.assertRaisesRegex(ValueError, 'unexpected local-zone observer count'):
                        compare(*captures, self.inputs)
