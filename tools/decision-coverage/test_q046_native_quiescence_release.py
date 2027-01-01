"""Raw-profile export creates private scratch storage when replaying a snapshot."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import q046_native_quiescence_release as collector


class ProfileExportTests(unittest.TestCase):
    def test_export_creates_missing_scratch_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'tdnsd'
            profile = root / 'run.profraw'
            binary.write_bytes(b'binary')
            profile.write_bytes(b'raw profile')
            scratch = root / 'snapshot' / '.reference' / 'profiles' / 'scratch'

            def merge(args, **kwargs):
                merged = Path(args[args.index('-o') + 1])
                self.assertTrue(merged.parent.is_dir())
                merged.write_bytes(b'merged profile')
                return None

            exported_json = json.dumps({'data': [{'functions': []}]})
            with patch.object(collector.subprocess, 'run', side_effect=merge), \
                    patch.object(collector.subprocess, 'check_output', return_value=exported_json):
                result = collector.export_profile(
                    binary, root / 'llvm-tools', profile, scratch,
                )

            self.assertTrue(scratch.is_dir())
            self.assertEqual(result['data'], [{'functions': []}])
            self.assertEqual(
                result['export_sha256'],
                hashlib.sha256(exported_json.encode()).hexdigest(),
            )


if __name__ == '__main__':
    unittest.main()
