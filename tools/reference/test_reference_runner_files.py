"""File identity and trust-isolation controls for disposable reference processes."""

import errno
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from reference_runner_files import copy_reference_file


class ReferenceRunnerFileTests(unittest.TestCase):
    def test_cross_filesystem_assembly_copy_preserves_contents(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, destination = root / 'Runner.dll', root / 'copied.dll'
            source.write_bytes(b'assembly from another filesystem')
            with patch('reference_runner_files.os.link', side_effect=OSError(errno.EXDEV, 'cross-device link')):
                copy_reference_file(source, destination)
            self.assertEqual(source.read_bytes(), destination.read_bytes())
            self.assertFalse(source.samefile(destination))

    def test_link_permission_failure_is_not_hidden_by_copying(self):
        with patch('reference_runner_files.os.link', side_effect=PermissionError(errno.EACCES, 'permission denied')):
            with self.assertRaises(PermissionError):
                copy_reference_file('Runner.dll', 'copied.dll')

    def test_assemblies_and_symbols_share_identical_storage(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'source'
            source.mkdir()
            for name in ('Runner.dll', 'Runner.pdb'):
                (source / name).write_bytes(b'reviewed immutable assembly')
            shutil.copytree(source, root / 'first', copy_function=copy_reference_file)
            shutil.copytree(source, root / 'second', copy_function=copy_reference_file)
            for name in ('Runner.dll', 'Runner.pdb'):
                self.assertTrue((source / name).samefile(root / 'first' / name))
                self.assertTrue((source / name).samefile(root / 'second' / name))
                self.assertEqual((root / 'first' / name).read_bytes(), b'reviewed immutable assembly')

    def test_trust_and_other_configuration_remain_independent(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'source'
            source.mkdir()
            for name in ('root-anchors.xml', 'Runner.runtimeconfig.json', 'future-config.xml'):
                (source / name).write_text('canonical configuration')
            shutil.copytree(source, root / 'first', copy_function=copy_reference_file)
            shutil.copytree(source, root / 'second', copy_function=copy_reference_file)
            for name in ('root-anchors.xml', 'Runner.runtimeconfig.json', 'future-config.xml'):
                self.assertFalse((source / name).samefile(root / 'first' / name))
                (root / 'first' / name).write_text('first process configuration')
                self.assertEqual((source / name).read_text(), 'canonical configuration')
                self.assertEqual((root / 'second' / name).read_text(), 'canonical configuration')

    def test_symlinked_assembly_preserves_copytree_dereferencing(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'source'
            source.mkdir()
            target = root / 'Target.dll'
            target.write_bytes(b'assembly behind a symbolic link')
            (source / 'Linked.dll').symlink_to(target)
            shutil.copytree(source, root / 'trial', copy_function=copy_reference_file)
            copied = root / 'trial/Linked.dll'
            self.assertFalse(copied.is_symlink())
            self.assertFalse(copied.samefile(target))
            self.assertEqual(copied.read_bytes(), target.read_bytes())


if __name__ == '__main__':
    unittest.main()
