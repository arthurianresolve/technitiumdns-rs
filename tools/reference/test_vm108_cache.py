import json
import unittest

from verify_vm108_cache import FOLDER, validate, validate_id_wrap, verify


def record():
    return json.loads((FOLDER / 'report.json').read_bytes())


class Vm108CacheTests(unittest.TestCase):
    def test_paired_workload(self):
        self.assertEqual(verify(require_current=False), 557056)

    def test_missing_pressure_cycle(self):
        data = record()
        data['runs'][1]['cycles'].pop()
        with self.assertRaisesRegex(ValueError, 'per-process workload differs'):
            validate(data, require_current=False)

    def test_candidate_refetch(self):
        data = record()
        data['runs'][1]['cycles'][0]['hot_peer_calls'] = 1
        with self.assertRaisesRegex(ValueError, 'expected peer-work difference changed'):
            validate(data, require_current=False)

    def test_invented_service_limit(self):
        data = record()
        data['method']['service_limits'] = {'p99_us': 1000}
        with self.assertRaisesRegex(ValueError, 'qualification limits differ'):
            validate(data, require_current=False)

    def test_omitted_background_samples(self):
        data = record()
        data['runs'][0]['background_samples'] = []
        with self.assertRaisesRegex(ValueError, 'resource samples missing'):
            validate(data, require_current=False)

    def test_unreproduced_id_overflow(self):
        data = json.loads((FOLDER / 'id-wrap-before-a.json').read_bytes())
        data.pop('error')
        with self.assertRaisesRegex(ValueError, 'failure was not reproduced'):
            validate_id_wrap(data, 'before')


if __name__ == '__main__':
    unittest.main()
