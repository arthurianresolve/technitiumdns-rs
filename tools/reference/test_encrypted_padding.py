import json
import unittest

from runtime_test_fixture import CURRENT_S05_EVIDENCE_FIXTURE, recorded_runtime
import verify_encrypted_padding as checker
from verify_encrypted_padding import CURRENT_REPORT, FOLDER, validate_original, validate_rust, verify


def original():
    return json.loads((FOLDER / 'original.json').read_bytes())


class EncryptedPaddingTests(unittest.TestCase):
    def test_paired_observations(self):
        self.assertEqual(verify(require_current=False), 16)

    @recorded_runtime(
        CURRENT_S05_EVIDENCE_FIXTURE, 'verify_encrypted_padding', 'verify_s05_gap_evidence'
    )
    def test_current_regression(self):
        self.assertEqual(verify(checker.FOLDER), 16)
        with self.assertRaisesRegex(ValueError, 'mode must be boolean'):
            verify(require_current=0)

    @recorded_runtime(
        CURRENT_S05_EVIDENCE_FIXTURE, 'verify_encrypted_padding', 'verify_s05_gap_evidence'
    )
    def test_current_regression_controls(self):
        for key, value in (('exit_code', False), ('passed', True), ('pid', 0),
                           ('pid', None), ('log_sha256', None), ('child', None)):
            with self.subTest(key=key, value=value):
                data = json.loads((FOLDER / CURRENT_REPORT).read_bytes())
                validate_rust(data)
                first, second = data['trials']
                if value is None:
                    value = second['parent'] if key == 'child' else first[key]
                second[key] = value
                with self.assertRaises(ValueError):
                    validate_rust(data)

    def test_archived_regression_is_not_current(self):
        for name in ('rust-regression.json', 'rust-regression-48af38e9.json'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'Rust case differs'):
                validate_rust(json.loads((FOLDER / name).read_bytes()))

    @recorded_runtime(
        CURRENT_S05_EVIDENCE_FIXTURE, 'verify_encrypted_padding', 'verify_s05_gap_evidence'
    )
    def test_release_build_and_edns_fixture_are_bound(self):
        record = json.loads((FOLDER / CURRENT_REPORT).read_bytes())
        for change in (dict(profile='dev'), dict(edns_sha256='0' * 64)):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'release profile or EDNS fixture'):
                validate_rust(record | change)
        with self.assertRaisesRegex(ValueError, 'build identity'):
            validate_rust(record | dict(daemon_sha256=record['test_binary_sha256']))

    def test_missing_peer_padding_control(self):
        data = original()
        data['results'][1]['peer_padding_bytes'] = None
        with self.assertRaisesRegex(ValueError, 'peer control differs'):
            validate_original(data)

    def test_lost_cached_a_record(self):
        data = original()
        data['results'][1]['replies'][1]['cached_types'] = []
        with self.assertRaisesRegex(ValueError, 'direct cache differs'):
            validate_original(data)

    def test_padding_leak_to_client(self):
        data = original()
        data['results'][1]['replies'][0]['padding_bytes'] = 31
        with self.assertRaisesRegex(ValueError, 'client result differs'):
            validate_original(data)

    def test_changed_original_assembly(self):
        data = original()
        data['results'][0]['loaded_assemblies']['DnsServerCore'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'assembly or raw digest differs'):
            validate_original(data)

    def test_failed_rust_regression(self):
        data = json.loads((FOLDER / 'rust-regression.json').read_bytes())
        data['trials'][0]['exit_code'] = 101
        with self.assertRaisesRegex(ValueError, 'regression failed or coverage differs'):
            validate_rust(data, require_current=False)


if __name__ == '__main__':
    unittest.main()
