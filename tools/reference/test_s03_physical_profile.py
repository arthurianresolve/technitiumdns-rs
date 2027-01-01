"""Bind dynamically inspected LLVM profiles to the exact ELF build ID."""

from hashlib import sha256
from pathlib import Path
import struct
import tempfile
import unittest

import s03_physical_profile as physical


class DynamicPhysicalProfileTests(unittest.TestCase):
    def test_profile_layout_is_bound_to_elf_and_binary_hash(self):
        binary = Path('/bin/true')
        build_id = physical.binary_build_id(binary)
        header = [0] * 19
        header[0] = 0xff6c70726f667281
        header[1] = 11
        header[2] = 32
        header[13] = physical.UINT64 - 1
        header[15] = physical.UINT64 - 1
        header[18] = 2
        raw = physical.HEADER.pack(*header) + struct.pack(
            '<Q20s4x', len(build_id), build_id.ljust(20, b'\0'))

        layout = physical.profile_layout(raw, binary)
        data, counters, delta = physical.sections(
            raw, sha256(binary.read_bytes()).hexdigest(), binary)
        self.assertEqual(layout.build_id, build_id)
        self.assertEqual((layout.records, layout.counters, layout.names), (0, 0, 0))
        self.assertIsNone(layout.data_sha)
        self.assertIsNone(layout.names_sha)
        self.assertEqual((len(data), len(counters), delta), (0, 0, -1))

    def test_profile_cannot_borrow_another_executable_identity(self):
        binary = Path('/bin/true')
        build_id = physical.binary_build_id(binary)
        header = [0] * 19
        header[0:3] = [0xff6c70726f667281, 11, 32]
        header[13] = physical.UINT64 - 1
        header[15] = physical.UINT64 - 1
        header[18] = 2
        raw = physical.HEADER.pack(*header) + struct.pack(
            '<Q20s4x', len(build_id), build_id.ljust(20, b'\0'))
        with self.assertRaisesRegex(ValueError, 'executable hash differs'):
            physical.sections(raw, '0' * 64, binary)

        changed = bytearray(raw)
        changed[physical.HEADER.size + 8] ^= 1
        with self.assertRaisesRegex(ValueError, 'build ID differs'):
            physical.profile_layout(changed, binary)

    def test_executable_identity_reflects_changed_file_bytes(self):
        source = Path('/bin/true').read_bytes()
        with tempfile.TemporaryDirectory() as temporary:
            binary = Path(temporary) / 'tdnsd'
            binary.write_bytes(source)
            before = physical.executable_identity(binary)
            binary.write_bytes(source[:-1] + bytes([source[-1] ^ 1]))
            after = physical.executable_identity(binary)
        self.assertNotEqual(before[0], after[0])
        self.assertEqual(before[1], after[1])


if __name__ == '__main__':
    unittest.main()
