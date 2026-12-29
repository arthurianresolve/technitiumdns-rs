"""Cross-check source, build and process ownership beyond the individual S05 pairs."""

import copy
import unittest
from unittest.mock import patch

from runtime_test_fixture import DESCRIPTOR_REPORTING, recorded_runtime
import verify_native_route_pairs as routes


class NativeRouteTests(unittest.TestCase):
    def setUp(self):
        self.zero = dict(source_commit='rev', daemon_executable_sha256='stock', process_ids=[1, 2])
        self.iterative = dict(source_commit='rev', daemon_executable_sha256='fixture',
                              peer_executable_sha256='peer', process_ids=[3, 4])
        self.denial = [dict(source_commit='rev', daemon_sha256='fixture', peer_sha256='peer',
                            runner_pid=5, cases=[dict(daemon_pid=6, peer_pid=7)])]

    def test_unrelated_executables_and_process_reuse_rejected(self):
        builds = [self.zero, self.iterative, self.denial]
        routes.check_builds('rev', *builds)
        for key, value in (('source_commit', 'other'), ('daemon_executable_sha256', 'stock'),
                           ('peer_executable_sha256', 'other'), ('process_ids', [1, 3]),
                           ('process_ids', [4, 7])):
            changed = copy.deepcopy(builds)
            changed[1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                routes.check_builds('rev', *changed)

    def test_only_latest_cohort_is_current_and_all_are_pinned(self):
        cohorts = (('first', 'old'), ('second', 'new'))
        with patch.object(routes, 'COHORTS', cohorts), patch.object(routes, 'verify_group') as pins, \
                patch.object(routes, 'compare') as compare:
            routes.verify()
        self.assertEqual([call.args[2] for call in pins.call_args_list], ['old', 'new'])
        self.assertEqual([(call.args[1], call.kwargs['current']) for call in compare.call_args_list],
                         [('first', False), ('second', True)])

    def test_pinned_observations(self):
        with recorded_runtime(DESCRIPTOR_REPORTING, 'verify_native_route_pairs', 'replay_native_ecs_cap_zero',
                              'check_iterative_ecs_candidate', 'check_iterative_nxdomain'):
            self.assertTrue(routes.verify())
