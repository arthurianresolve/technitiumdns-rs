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

    def run_verifier(self, *, require_current=True):
        with (patch.object(verifier, 'FOLDER', self.folder),
              patch.object(verifier, 'verify_group')):
            return verifier.verify(require_current=require_current)

    def mutate_json(self, name, mutate):
        path = self.folder / name
        record = json.loads(path.read_bytes())
        mutate(record)
        path.write_text(json.dumps(record))

    def test_pinned_signed_ecs_matrix_remains_archive_qualified(self):
        result = self.run_verifier(require_current=False)
        self.assertEqual((result['daemons'], result['replies'], result['observer_snapshots']),
                         (64, 512, 256))

    def test_current_source_mode_rejects_the_stale_pool_snapshot(self):
        with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
            self.run_verifier(require_current=True)

    def test_archive_mode_accepts_the_pinned_capture_without_current_source_credit(self):
        result = self.run_verifier(require_current=False)
        self.assertEqual(result['schedules'], 6)

    def test_filename_must_match_transport_and_schedule(self):
        self.mutate_json(verifier.RECORDS[0], lambda row: row.update(schedule='overlap'))
        with self.assertRaisesRegex(ValueError, 'filename and schedule'):
            self.run_verifier(require_current=False)

    def test_each_schedule_must_retain_its_per_source_peer_counts(self):
        name = verifier.RECORDS[0]
        record = json.loads((self.folder / name).read_bytes())
        record['stock']['trials'][0]['queries'].pop()
        (self.folder / name).write_text(json.dumps(record))
        with patch.object(verifier, 'verify_record') as record_verifier, \
                self.assertRaisesRegex(ValueError, 'peer query counts|per-source query multiplicity'):
            self.run_verifier(require_current=False)
        self.assertEqual(record_verifier.call_count, 1)

    def test_peer_validation_types_cannot_offset_each_other(self):
        name = 'ecs-dot-exact.json'

        def redistribute_validation(record):
            queries = record['stock']['trials'][0]['queries']
            row = next(query for query in queries
                       if query['source'] == '2001:db8::22'
                       and query['name'] == 'com.' and query['type'] == 'DNSKEY')
            row['type'] = 'DS'

        self.mutate_json(name, redistribute_validation)
        with self.assertRaisesRegex(ValueError, 'per-source query multiplicity differs'):
            self.run_verifier(require_current=False)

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
            self.run_verifier(require_current=False)

    def test_build_role_mutation_is_rejected(self):
        self.mutate_json('builds.json',
                         lambda rows: rows[0].update(binary_sha256='0' * 64))
        with self.assertRaisesRegex(ValueError, 'build role'):
            self.run_verifier(require_current=False)


if __name__ == '__main__':
    unittest.main()
