"""Independent mutation controls for S07 UPDATE capture review."""

import copy
import json
from pathlib import Path
import tempfile
import unittest

from compare_update_permission import INPUT, check_observation, paired, verify


class UpdatePermissionControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.observation = verify()['observation']
        cls.inputs = json.loads(INPUT.read_bytes())

    def changed(self):
        return copy.deepcopy(self.observation)

    def test_denied_reply_substitution(self):
        row = self.changed()
        row['observations'][0]['update_reply_hex'] = row['observations'][3]['update_reply_hex']
        with self.assertRaisesRegex(ValueError, 'reply wire'):
            check_observation(row, self.inputs)

    def test_prerequisite_removed_from_query(self):
        row = self.changed()
        row['observations'][1]['update_query_hex'] = row['observations'][0]['update_query_hex']
        with self.assertRaisesRegex(ValueError, 'query wire'):
            check_observation(row, self.inputs)

    def test_denied_update_changed_serial(self):
        row = self.changed()
        row['observations'][1]['state']['serial'] = 101
        with self.assertRaisesRegex(ValueError, 'state policy or serial'):
            check_observation(row, self.inputs)

    def test_denied_update_changed_journal(self):
        row = self.changed()
        row['observations'][0]['state']['history'][0]['ttl'] += 1
        with self.assertRaisesRegex(ValueError, 'denied or unmet UPDATE changed journal'):
            check_observation(row, self.inputs)

    def test_restart_loses_added_record(self):
        row = self.changed()
        row['after_restart']['added'].clear()
        with self.assertRaisesRegex(ValueError, 'restart state'):
            check_observation(row, self.inputs)

    def test_loaded_assembly_digest_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            for label, pid in (('a', 10001), ('b', 10002)):
                row = self.changed()
                row['process'] = pid
                row['assemblies'][0]['sha256'] = '0' * 64
                (directory / f'reference-{label}.jsonl').write_text(json.dumps(row) + '\n')
            with self.assertRaisesRegex(ValueError, 'loaded assembly'):
                paired(directory)

    def test_same_process_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            row = self.changed()
            row['process'] = 10001
            for label in ('a', 'b'):
                (directory / f'reference-{label}.jsonl').write_text(json.dumps(row) + '\n')
            with self.assertRaisesRegex(ValueError, 'processes not independent'):
                paired(directory)


if __name__ == '__main__':
    unittest.main()
