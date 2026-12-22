import copy
import hashlib
import json
import unittest

from compare_wildcard_udp import EVIDENCE, compare, frozen_reference


class WildcardUdpComparison(unittest.TestCase):
    def setUp(self):
        self.original = frozen_reference()
        data = (EVIDENCE / 'wildcard-udp-rust.json').read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         '00efb1210dfe8ca48b1ae4e8ecd42868c4ffaf6b4ce45e0bd0c5b282902a8af9')
        self.candidate = json.loads(data)

    def test_recorded_comparison(self):
        compare(self.original, self.candidate)

    def test_reject_controls(self):
        for label, change in (
                ('completion order', lambda r: r['cases'][0]['replies'].reverse()),
                ('candidate reply source', lambda r: r['cases'][2]['replies'][0].update(scope=0)),
                ('DNS wire or source port', lambda r: r['cases'][1]['replies'][0].update(wire_sha256='wrong')),
                ('peer count', lambda r: r['cases'][0].update(peer_queries=3)),
                ('policy control', lambda r: r['cases'][2].update(context_control=False)),
                ('reused process', lambda r: r['process_ids'].__setitem__(1, r['process_ids'][0]))):
            with self.subTest(label=label):
                mutated = copy.deepcopy(self.candidate)
                change(mutated)
                with self.assertRaisesRegex(ValueError, label):
                    compare(self.original, mutated)
