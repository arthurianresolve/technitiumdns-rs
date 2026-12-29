"""Correctness checks for the live MI-028 workload and DNS wire observer."""

import struct
import tempfile
from pathlib import Path
import unittest

import ecs_daemon_profile as profile
import verify_ecs_daemon_profile as verify


class EcsDaemonProfileTests(unittest.TestCase):
    def test_query_and_synthetic_peer_answer_preserve_scope(self):
        for family in profile.DEFAULT_FAMILIES:
            with self.subTest(family=family):
                query = profile.query_wire(0x1234, 'ecs.profile.example.', family, 37)
                self.assertEqual(profile.parse_name(query, 12)[0], 'ecs.profile.example.')
                family_code, source, scope, address = profile.parse_ecs(query)
                expected_family, expected_source, _ = profile.family_spec(family)
                self.assertEqual((family_code, source, scope, address),
                                 (expected_family, expected_source, 0,
                                  profile.subnet_bytes(family, 37)))
                response = profile.answer_wire(query, family)
                profile.verify_response(response, 0x1234, 'ecs.profile.example.', family, 37)

    def test_wire_observers_reject_wrong_ecs_and_answer_content(self):
        query = profile.query_wire(9, 'ecs.profile.example.', 'ipv4', 2)
        response = bytearray(profile.answer_wire(query, 'ipv4'))
        with self.assertRaisesRegex(ValueError, 'response ECS scope differs'):
            profile.verify_response(bytes(response[:-1] + b'\x03'), 9,
                                    'ecs.profile.example.', 'ipv4', 2)
        wrong_scope_query = profile.query_wire(9, 'ecs.profile.example.', 'ipv4', 2)
        with self.assertRaisesRegex(ValueError, 'upstream ECS differs'):
            profile.answer_wire(wrong_scope_query, 'ipv6')

    def test_wire_observer_accepts_remaining_cache_ttl(self):
        query = profile.query_wire(9, 'ecs.profile.example.', 'ipv4', 2)
        response = bytearray(profile.answer_wire(query, 'ipv4'))
        answer_ttl = profile.question_end(response) + 2 + 4
        struct.pack_into('!I', response, answer_ttl, 59)
        profile.verify_response(bytes(response), 9, 'ecs.profile.example.', 'ipv4', 2)
        struct.pack_into('!I', response, answer_ttl, 0)
        with self.assertRaisesRegex(ValueError, 'DNS answer content differs'):
            profile.verify_response(bytes(response), 9, 'ecs.profile.example.', 'ipv4', 2)

    def test_nearest_rank_percentiles_and_empty_input(self):
        self.assertEqual(profile.percentile([7, 1, 5, 3], 0.50), 3)
        self.assertEqual(profile.percentile([7, 1, 5, 3], 0.95), 7)
        with self.assertRaises(ValueError):
            profile.percentile([], 0.99)

    def test_profile_dimensions_are_distinct_per_view_and_name(self):
        config = profile.make_forwarding_config(('127.0.0.1', 53000), 4)
        self.assertEqual(len(config['networkGroupMap']), 4)
        self.assertEqual(len(config['groups']), 4)
        self.assertEqual(len({entry['name'] for entry in config['groups']}), 4)

    def test_profile_verifier_recomputes_nearest_rank_summary(self):
        record = {
            'requests': 4, 'peer_queries': 0, 'latency_ns': [7, 1, 5, 3],
            'p50_ns': 3, 'p95_ns': 7, 'p99_ns': 7,
        }
        verify._distribution(record, 4, 0, 'warm')
        record['p99_ns'] = 5
        with self.assertRaisesRegex(ValueError, 'p99_ns differs'):
            verify._distribution(record, 4, 0, 'warm')

    def test_profile_writer_preserves_an_existing_capture(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'capture.json'
            profile.write_report(path, {'schema': 1})
            with self.assertRaises(FileExistsError):
                profile.write_report(path, {'schema': 2})
            self.assertEqual(path.read_text(), '{\n  "schema": 1\n}\n')
            self.assertEqual(list(path.parent.iterdir()), [path])


if __name__ == '__main__':
    unittest.main()
