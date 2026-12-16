import copy
import json
import unittest

from compare import ROOT
from compare_forwarding import compare


class ForwardingComparatorTests(unittest.TestCase):
    def setUp(self):
        fixtures = ROOT / 'evidence/s04'
        self.inputs = json.loads((fixtures / 'forwarding-adguard-schemes-inputs.json').read_text())
        self.reference = json.loads((fixtures / 'forwarding-adguard-schemes-reference.json').read_text())
        self.first = (dict(self.reference['provenance'], process=1), self.reference['observations'])
        self.second = (dict(self.reference['provenance'], process=2), copy.deepcopy(self.first[1]))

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
            ('h3-omitted', 'https://example.test/dns-query'),
            ('h3-explicit', 'h3://example.test/dns-query'),
        ):
            with self.subTest(snapshot=snapshot):
                captures = copy.deepcopy((self.first, self.second))
                for capture in captures:
                    self.probe(capture, snapshot)['routes'][0]['forwarder'] = endpoint
                with self.assertRaisesRegex(ValueError, 'H3 endpoint spelling differs'):
                    compare(*captures, self.inputs)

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
