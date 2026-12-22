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

    def test_pids_from_separate_hosts_may_overlap(self):
        candidate = copy.deepcopy(self.candidate)
        candidate_pids = {pid for run in candidate['process_ids'] for pid in run}
        reference_pid = next(pid for run in self.original['process_ids']
                             for pid in run if pid not in candidate_pids)
        candidate['process_ids'][0][0] = reference_pid
        compare(self.original, candidate)

    def test_current_source_recapture(self):
        reports = []
        for actor, digest in (
                ('reference', '8f524c6ff43ea3cac8ec0064b1b696969494fe52f01ec1ba5bc3f8456d965d90'),
                ('rust', '5065cf92ceae0daa37bd6604f246fa5e06ce9d6be0156332346dffa6a450a2d9')):
            data = (EVIDENCE / f'source-09c84d3-{actor}.json').read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
            reports.append(json.loads(data))
        original, candidate = reports
        compare(original, candidate)
        self.assertEqual(candidate['commit'], '09c84d366d3c75506626f30b181ced7d58eae902')
        for field in ('cases', 'assemblies', 'server_commit', 'library_commit', 'collision_exit'):
            self.assertEqual(original[field], self.original[field])

    def test_internal_destination_counter_controls(self):
        original = copy.deepcopy(self.original)
        original['cases'][0]['destination_counts'] = [
            {'ip': '127.0.0.2', 'port': 54053, 'count': 1},
            {'ip': '127.0.0.3', 'port': 54053, 'count': 1},
        ]
        compare(original, self.candidate)
        original['cases'][0]['destination_counts'][1]['count'] = 0
        with self.assertRaisesRegex(ValueError, 'reference internal destination counts'):
            compare(original, self.candidate)

    def test_internal_destination_counter_recapture(self):
        reports = []
        for actor, digest in (
                ('reference', '5095182d6559e79da460475c43ea040f2dfbc101f612981eb32647afef4a8818'),
                ('rust', 'e5dbbfeebfaf826ba7c1366ee87010132660bdc2ee8635131f9080c5b3a040c6')):
            data = (EVIDENCE / f'source-25cdaf3-{actor}.json').read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
            reports.append(json.loads(data))
        original, candidate = reports
        compare(original, candidate)
        self.assertEqual(candidate['commit'], '25cdaf3ca3620f66f2eece1454dcac5a3747ff9b')
        self.assertEqual(
            [[row['count'] for row in case['destination_counts']] for case in original['cases']],
            [[1, 1], [2], [1, 1]],
        )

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
