"""Reject corrupted S03 interface evidence without granting review approval."""
import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('s03_multi_interface_udp', ROOT / 'tools/transport/multi_interface_udp.py')
PROBE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROBE)


class OrdinaryBuild(unittest.TestCase):
    def setUp(self):
        self.artifacts = [dict(reason='compiler-artifact', manifest_path=str(ROOT/'crates'/name/'Cargo.toml'),
                               fresh=False) for name in ('tdnsd', 'tdns-policy', 'tdns-resolver')]

    def test_external_cache_is_allowed(self):
        registry = dict(reason='compiler-artifact', manifest_path='/registry/dep/Cargo.toml', fresh=True)
        PROBE.check_ordinary_build([registry, *self.artifacts, dict(reason='build-finished')])

    def test_relinked_daemon_cannot_hide_a_cached_policy_observer(self):
        self.artifacts[1]['fresh'] = True
        with self.assertRaisesRegex(ValueError, 'reused project artifact crates/tdns-policy'):
            PROBE.check_ordinary_build(self.artifacts)

    def test_missing_dependency_is_not_a_rebuild(self):
        with self.assertRaisesRegex(ValueError, 'ordinary daemon build incomplete'):
            PROBE.check_ordinary_build(self.artifacts[:1])


class MultiInterfaceEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((ROOT / 'evidence/s03/multi-interface-udp/report.json').read_text())

    def test_pinned_record_and_all_seven_controls(self):
        PROBE.validate_record(self.record)
        self.assertEqual(len(PROBE.controls(self.record['repetitions'][0])), 7)

    def test_binary_identity_cannot_be_substituted(self):
        changed = copy.deepcopy(self.record)
        changed['repetitions'][0]['phases'][0]['daemon']['binary_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'observed binary differs'):
            PROBE.validate_record(changed)

    def test_repeated_processes_cannot_be_counted_as_a_second_run(self):
        changed = copy.deepcopy(self.record)
        changed['repetitions'][1] = copy.deepcopy(changed['repetitions'][0])
        with self.assertRaisesRegex(ValueError, 'process identity reused'):
            PROBE.validate_record(changed)

    def test_review_approval_cannot_be_inferred(self):
        changed = copy.deepcopy(self.record)
        changed['review_status'] = 'accepted'
        with self.assertRaisesRegex(ValueError, 'unsupported review claim'):
            PROBE.validate_record(changed)

    def test_packet_parser_rejects_wrong_owner_and_trailing_record_data(self):
        query = PROBE.question(7, 'controlled.lab.example.com', 1)
        reply = struct.pack('!6H', 7, 0x8180, 1, 1, 0, 0) + query[12:]
        record = struct.pack('!HHIH', 1, 1, 30, 4) + bytes([192, 0, 2, 50])
        valid = reply + b'\xc0\x0c' + record
        self.assertEqual(PROBE.answer(valid, query, 1, '192.0.2.50')['id'], 7)
        with self.assertRaisesRegex(ValueError, 'wrong answer owner'):
            PROBE.answer(reply + b'\x05other\0' + record, query, 1, '192.0.2.50')
        with self.assertRaisesRegex(ValueError, 'wrong complete DNS record'):
            PROBE.answer(valid + b'\0', query, 1, '192.0.2.50')


class MultiInterfaceAfterDoqLifecycleEvidence(MultiInterfaceEvidence):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((ROOT / 'evidence/s03/multi-interface-udp/report-after-doq-lifecycle.json').read_text())


class MultiInterfaceAfterClientAdmissionEvidence(MultiInterfaceEvidence):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((ROOT / 'evidence/s03/multi-interface-udp/report-after-client-admission.json').read_text())


if __name__ == '__main__':
    unittest.main()
