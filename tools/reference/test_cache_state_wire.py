"""Exercise packet-free descriptions and unchanged semantic checks on frozen data."""

import json
import struct
import unittest

import cache_state_refresh as refresh
import cache_state_wire as packet
import native_observer_build as build


class CacheStateWireTests(unittest.TestCase):
    def test_observer_build_cannot_clean_the_workspace_target(self):
        for target in (refresh.ROOT, refresh.ROOT / 'target'):
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, 'separate reference target'):
                build.build(refresh.ROOT, refresh.ROOT / '.reference/unused-observer', target, {}, refresh.observer.POOL, b'')

    def frame(self):
        question = b'\x05probe\x07example\0\0\1\0\1'
        answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes([192, 0, 2, 77])
        opt = struct.pack('!BHHIH', 0, 41, 1232, 0, 0)
        return (struct.pack('!6H', 100, 0x8180, 1, 1, 0, 1) + question + answer + opt).hex()

    def test_compressed_a_and_opt_keep_their_semantic_fields(self):
        description = packet.describe(self.frame())
        expanded = packet.semantic_wire(description)
        self.assertNotEqual(expanded, self.frame())
        compared = packet.describe(expanded)
        self.assertEqual(compared['header'], description['header'])
        self.assertEqual(compared['question'], description['question'])
        self.assertEqual(compared['sections'], description['sections'])

    def test_invalid_descriptions_and_packet_shapes_are_rejected(self):
        for path, value in ((('sha256',), 'bad'), (('octets',), 12), (('octets',), 65536),
                            (('header', 2), 0), (('header', 0), True), (('question', 'kind'), True),
                            (('question', 'name'), 'a..example'), (('sections', 0, 0, 'kind'), 28),
                            (('sections', 0, 0, 'data_hex'), '00')):
            description = packet.describe(self.frame()); cell = description
            for part in path[:-1]: cell = cell[part]
            cell[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError): packet.semantic_wire(description)
        for wire in ('00', self.frame() + '00'):
            with self.subTest(wire=wire), self.assertRaises(ValueError): packet.describe(wire)

    def test_all_frozen_schedules_keep_their_original_semantic_checks(self):
        for suite in refresh.previous.SUITES:
            report = json.loads((refresh.ROOT / 'evidence/s05/cache-state' / (suite + '.json')).read_bytes())['runs'][0]['report']
            projected = refresh.project(suite, report)
            with self.subTest(suite=suite):
                refresh.previous.validate_wire(suite, refresh.checker_report(suite, projected), current=False)
                for forbidden in ('"wire_hex"', '"query_hex"', '"response_hex"', '"peer_response_hex"'):
                    self.assertNotIn(forbidden, json.dumps(projected))

    def test_changed_peer_input_digests_are_rejected(self):
        for suite in ('udp_late', 'stale_broad_fallback'):
            report = json.loads((refresh.ROOT / 'evidence/s05/cache-state' / (suite + '.json')).read_bytes())['runs'][0]['report']
            projected = refresh.project(suite, report)
            if suite == 'udp_late': projected['rows'][0]['injections'][0]['wire_sha256'] = '0' * 64
            else: projected['result']['rows'][0]['peer_response_sha256'] = '0' * 64
            with self.subTest(suite=suite), self.assertRaisesRegex(ValueError, 'input digest'):
                refresh.checker_report(suite, projected)


if __name__ == '__main__':
    unittest.main()
