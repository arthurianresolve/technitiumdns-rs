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

    def h3_probe(self, capture):
        return next(row for row in capture[1] if row['snapshot'] == 'h3-omitted' and row['id'] == 'probe')

    def test_pinned_observations_pass(self):
        self.assertEqual(compare(self.first, self.second, self.inputs)['impact'], self.reference['impact'])

    def test_rejects_wrong_protocol_on_h3_endpoint_in_both_captures(self):
        for capture in (self.first, self.second):
            self.h3_probe(capture)['routes'][0]['protocol'] = 'Tcp'
        with self.assertRaisesRegex(ValueError, 'H3 endpoint requires the HTTPS discriminator'):
            compare(self.first, self.second, self.inputs)

    def test_rejects_non_integer_probe_count_in_either_capture(self):
        for index in (0, 1):
            for value in (True, 1.0):
                with self.subTest(capture=index, value=value):
                    captures = copy.deepcopy((self.first, self.second))
                    self.h3_probe(captures[index])['local_checks'] = value
                    with self.assertRaisesRegex(ValueError, 'unexpected local-zone observer count'):
                        compare(*captures, self.inputs)
