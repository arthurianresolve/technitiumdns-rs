"""Cross-check source, build and process ownership beyond the individual S05 pairs."""

import copy
import json
from pathlib import Path
import subprocess
import tempfile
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


class RouteReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = cls.enterClassContext(recorded_runtime(
            DESCRIPTOR_REPORTING, 'verify_native_route_pairs', 'replay_native_ecs_cap_zero',
            'check_iterative_ecs_candidate', 'check_iterative_nxdomain'))
        cls.current = root / 'evidence/s05/native-route-pairs-87a08498'
        cls.archive = root / 'evidence/s05/native-route-pairs-c1ee97d7'

    def test_pinned_observations(self):
        self.assertTrue(routes.verify())

    def test_inputs_checked_once_per_pair_and_again_on_change(self):
        first, second = [self.current / f'cap-zero-{part}.json' for part in 'ab']
        cap = routes.cap
        with tempfile.TemporaryDirectory() as folder, patch.object(cap, 'load_inputs', wraps=cap.load_inputs) as load:
            cap.compare_independent(first, second)
            load.assert_called_once_with()
            changed = Path(folder) / 'changed.json'
            inputs = json.loads(cap.NO_CLIENT_INPUT.read_bytes())
            inputs['max_source'] = 1
            changed.write_text(json.dumps(inputs))
            with patch.object(cap, 'NO_CLIENT_INPUT', changed), self.assertRaisesRegex(ValueError, 'input profile'):
                cap.compare_independent(first, second)
            self.assertEqual(load.call_count, 2)

            report = json.loads(second.read_bytes())
            report['result']['explicit_client']['answer'] = '192.0.2.99'
            changed.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, 'client answer or TTL differs'):
                cap.compare_independent(first, changed)

    def test_pre_batch_manifests_are_archive_only(self):
        for name, verify in (
                ('cap-zero', lambda row, current: routes.cap.validate_provenance(
                    row['provenance'], require_current=current)),
                ('iterative-ecs', lambda row, current: routes.ecs.validate(
                    row, routes.ROOT, require_current=current))):
            with self.subTest(name=name):
                old = json.loads((self.archive / f'{name}-a.json').read_bytes())
                verify(old, False)
                with self.assertRaisesRegex(ValueError, 'identity'):
                    verify(old, True)
                new = json.loads((self.current / f'{name}-a.json').read_bytes())
                with patch('subprocess.run', wraps=subprocess.run) as git:
                    verify(new, True)
                commands = [call.args[0][:3] for call in git.call_args_list]
                self.assertEqual(commands.count(['git', 'cat-file', '--batch']), 1)
                self.assertFalse(any(cmd[:2] == ['git', 'show'] for cmd in commands))
                hashes = new.get('provenance', new)['source_sha256']
                helper = 'tools/reference/committed_sources.py'
                self.assertIn(helper, hashes)
                hashes[helper] = '0' * 64
                with self.assertRaisesRegex(ValueError, 'committed_sources.py'):
                    verify(new, True)

    def test_denial_controls_recheck_independence_without_reading_git(self):
        first, second = [json.loads((self.current / f'iterative-nxdomain-{part}.json').read_bytes())
                         for part in 'ab']
        with patch('subprocess.run', side_effect=AssertionError('unexpected Git read')):
            routes.negative.controls(first, second)
            second['namespace'] = first['namespace']
            with self.assertRaisesRegex(ValueError, 'namespace reused'):
                routes.negative.verify_independence(first, second)
