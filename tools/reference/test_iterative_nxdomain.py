"""Check that minimized-negative evidence rejects wrong results and identities."""

import copy
import json
import unittest

from check_iterative_nxdomain import ROOT, controls, verify_before, verify_cases, verify_pair


class IterativeNegativeTests(unittest.TestCase):
    def setUp(self):
        self.first, self.second = [json.loads((ROOT / f'evidence/s05/resolver-iterative-nxdomain-f81a7e3-{part}.json').read_bytes())
                                   for part in ('a', 'b')]

    def test_pair_and_all_controls(self):
        verify_pair(self.first, self.second, require_current=False)
        controls(self.first, self.second)

    def test_do_cd_and_matrix_are_not_interchangeable(self):
        for change in (
            lambda cases: cases.reverse(),
            lambda cases: cases[1]['phases'][2].update(cd=False),
            lambda cases: cases[1]['phases'][4].update(ad=True),
            lambda cases: cases[1]['phases'][0].update(rcode=True),
        ):
            altered = copy.deepcopy(self.first['cases'])
            change(altered)
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify_cases(altered)

    def test_record_types_and_cumulative_query_counts_are_strict(self):
        for field, value in (('answers', [True, 46]), ('authority', [6.0]),
                             ('authority', [False]), ('authority', [65536])):
            altered = copy.deepcopy(self.first['cases'])
            altered[0]['phases'][0][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                verify_cases(altered)
        altered = copy.deepcopy(self.first['cases'])
        for phase in altered[0]['phases'][2:]:
            phase['peer_queries'] = altered[0]['phases'][1]['peer_queries'] - 1
        with self.assertRaisesRegex(ValueError, 'peer observation'):
            verify_cases(altered)

    def test_recorded_processes_and_namespaces_must_be_distinct(self):
        altered = copy.deepcopy(self.second)
        altered['cases'][0]['peer_pid'] = self.first['cases'][0]['peer_pid']
        with self.assertRaisesRegex(ValueError, 'process reused across runs'):
            verify_pair(self.first, altered, require_current=False)

    def test_baseline_requires_the_observed_failure_and_both_validation_modes(self):
        before = json.loads((ROOT / 'evidence/s05/resolver-iterative-nxdomain-before-eca6ffa-peer-f81a7e3.json').read_bytes())
        verify_before(before, self.first)
        for change in (
            lambda record: record['cases'][0]['reply'].update(rcode=3),
            lambda record: record['cases'][1].update(validate=1),
            lambda record: record['cases'][0].update(terminal_query_type=1),
            lambda record: record['cases'][1].update(daemon_pid=record['cases'][0]['daemon_pid']),
            lambda record: record.update(peer_sha256='0' * 64),
        ):
            altered = copy.deepcopy(before)
            change(altered)
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify_before(altered, self.first)


if __name__ == '__main__':
    unittest.main()
