import json
import unittest

from verify_udp_checked_ecs_cache import FOLDER, validate, verify
from runtime_test_fixture import check_replay


def record():
    return json.loads((FOLDER / 'observer-a.json').read_bytes())


class UdpCheckedEcsCacheTests(unittest.TestCase):
    def test_paired_runs(self):
        self.assertEqual(verify(require_current=False), 8)

    def test_requalified_current_paired_runs(self):
        self.assertEqual(check_replay(self, verify, record()), 8)

    def test_changed_peer_work(self):
        data = record()
        data['trials'][0]['replies'][4]['peer_queries'] = 2
        with self.assertRaisesRegex(ValueError, 'wire or peer-work result differs'):
            validate(data, 'observer', require_current=False)

    def test_merged_validation_partition(self):
        data = record()
        row = data['snapshots'][4]
        next(entry for entry in row['entries'] if not entry['unchecked'])['unchecked'] = True
        with self.assertRaisesRegex(ValueError, 'checked and CD cache entries merged'):
            validate(data, 'observer', require_current=False)

    def test_wrong_warm_scope(self):
        data = record()
        row = data['snapshots'][3]
        for entry in row['entries']:
            entry['selected'] = not entry['selected']
        with self.assertRaisesRegex(ValueError, 'selected the wrong validation or scope'):
            validate(data, 'observer', require_current=False)

    def test_missing_publication(self):
        data = record()
        data['snapshots'].pop(0)
        with self.assertRaisesRegex(ValueError, 'observation coverage differs'):
            validate(data, 'observer', require_current=False)


if __name__ == '__main__':
    unittest.main()
