import json
import unittest

from verify_iterative_cache_boundary import FOLDER, validate, verify
from runtime_test_fixture import check_replay


def record(variant='observer'):
    return json.loads((FOLDER / (variant + '-a.json')).read_bytes())


class IterativeCacheBoundaryTests(unittest.TestCase):
    def test_paired_runs(self):
        self.assertEqual(verify(require_current=False), 48)

    def test_requalified_current_paired_runs(self):
        self.assertEqual(check_replay(self, verify, record()), 48)

    def test_unsolicited_answer_admission(self):
        data = record()
        data['snapshots'][1]['entry_count'] = 1
        with self.assertRaisesRegex(ValueError, 'cache entries missing'):
            validate(data, 'observer', require_current=False)

    def test_missing_failure_state(self):
        data = record()
        data['snapshots'][1]['failure_count'] = 0
        with self.assertRaisesRegex(ValueError, 'cache admission differs'):
            validate(data, 'observer', require_current=False)

    def test_changed_validation_partition(self):
        data = record()
        data['snapshots'][0]['entries'][0]['validating'] = True
        with self.assertRaisesRegex(ValueError, 'cached proof metadata differs'):
            validate(data, 'observer', require_current=False)

    def test_unmeasured_dnscrypt_admission(self):
        data = record()
        data['admission'][-1]['peer_queries'] = 1
        with self.assertRaisesRegex(ValueError, 'admission boundary differs'):
            validate(data, 'observer', require_current=False)

    def test_lost_readiness_control(self):
        data = record()
        data['admission'][-1]['ecs_disabled'] = 'same-shape-rejection'
        with self.assertRaisesRegex(ValueError, 'admission boundary differs'):
            validate(data, 'observer', require_current=False)

    def test_changed_wire_result(self):
        data = record('stock')
        data['profiles'][0]['normal_reply']['do'] = False
        with self.assertRaisesRegex(ValueError, 'outcome changed'):
            validate(data, 'stock', require_current=False)


if __name__ == '__main__':
    unittest.main()
