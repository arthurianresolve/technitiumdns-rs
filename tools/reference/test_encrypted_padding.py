import json
import unittest

from verify_encrypted_padding import FOLDER, validate_original, validate_rust, verify


def original():
    return json.loads((FOLDER / 'original.json').read_bytes())


class EncryptedPaddingTests(unittest.TestCase):
    def test_paired_observations(self):
        self.assertEqual(verify(require_current=False), 16)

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
