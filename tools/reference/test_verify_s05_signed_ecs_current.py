"""Mutation checks for the scoped current-source signed ECS verifier."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import verify_s05_signed_ecs_current as verifier


class CurrentSignedEcsVerifierTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        for path in verifier.FOLDER.glob('*.json'):
            (self.folder / path.name).write_bytes(path.read_bytes())

    def run_verifier(self):
        with (patch.object(verifier, 'FOLDER', self.folder),
              patch.object(verifier, 'verify_group')):
            return verifier.verify()

    def mutate_json(self, name, mutate):
        path = self.folder / name
        record = json.loads(path.read_bytes())
        mutate(record)
        path.write_text(json.dumps(record))

    def test_pinned_current_matrix_passes(self):
        result = self.run_verifier()
        self.assertEqual((result['daemons'], result['replies'], result['observer_snapshots']),
                         (64, 512, 256))

    def test_missing_schedule_is_rejected(self):
        (self.folder / verifier.RECORDS[0]).unlink()
        with self.assertRaisesRegex(ValueError, 'inventory'):
            self.run_verifier()

    def test_reused_process_identity_is_rejected(self):
        first = json.loads((self.folder / verifier.RECORDS[0]).read_bytes())
        duplicate = first['stock']['trials'][0]['daemon_pid']
        self.mutate_json(verifier.RECORDS[1],
                         lambda row: row['stock']['trials'][0].update(daemon_pid=duplicate))
        with self.assertRaisesRegex(ValueError, 'process'):
            self.run_verifier()

    def test_build_role_mutation_is_rejected(self):
        self.mutate_json('builds.json',
                         lambda rows: rows[0].update(binary_sha256='0' * 64))
        with self.assertRaisesRegex(ValueError, 'build role'):
            self.run_verifier()


if __name__ == '__main__':
    unittest.main()
