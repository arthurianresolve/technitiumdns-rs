"""Check that minimized-negative evidence rejects wrong results and identities."""

import copy
import json
import unittest

from check_iterative_nxdomain import ROOT, controls, verify_cases, verify_pair


class IterativeNegativeTests(unittest.TestCase):
    def setUp(self):
        self.first, self.second = [json.loads((ROOT / f'evidence/s05/resolver-iterative-nxdomain-54ae4b1-{part}.json').read_bytes())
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

    def test_recorded_processes_and_namespaces_must_be_distinct(self):
        altered = copy.deepcopy(self.second)
        altered['cases'][0]['peer_pid'] = self.first['cases'][0]['peer_pid']
        with self.assertRaisesRegex(ValueError, 'process reused across runs'):
            verify_pair(self.first, altered, require_current=False)


if __name__ == '__main__':
    unittest.main()
