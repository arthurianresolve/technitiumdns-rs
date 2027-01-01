"""Cross-check source, build and process ownership beyond the individual S05 pairs."""

import copy
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from runtime_test_fixture import REQUALIFIED_EVIDENCE_FIXTURE, recorded_runtime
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
                patch.object(routes, 'compare') as compare, \
                patch.object(routes, 'same_runtime_source', return_value=True):
            self.assertTrue(routes.verify())
        self.assertEqual([call.args[2] for call in pins.call_args_list], ['old', 'new'])
        self.assertEqual([(call.args[1], call.kwargs['current']) for call in compare.call_args_list],
                         [('first', False), ('second', True)])

    def test_stale_latest_cohort_replays_historically_and_returns_requalification(self):
        cohorts = (('first', 'old'), ('second', 'new'))
        with patch.object(routes, 'COHORTS', cohorts), patch.object(routes, 'verify_group'), \
                patch.object(routes, 'compare') as compare, \
                patch.object(routes, 'same_runtime_source', return_value=False):
            self.assertFalse(routes.verify())
        self.assertEqual([(call.args[1], call.kwargs['current']) for call in compare.call_args_list],
                         [('first', False), ('second', False)])

    def test_stale_cli_uses_requalification_exit_status(self):
        with patch.object(routes, 'verify', return_value=False), redirect_stdout(StringIO()):
            self.assertEqual(routes.main(), 3)


class RouteReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = cls.enterClassContext(recorded_runtime(
            REQUALIFIED_EVIDENCE_FIXTURE, 'verify_native_route_pairs', 'replay_native_ecs_cap_zero',
            'check_iterative_ecs_candidate', 'check_iterative_nxdomain'))
        # This source fixture predates the 299a8fc3 cohort. Test the latest
        # cohort available in its recorded tree and keep the new capture
        # covered by the live verifier run.
        cls.fixture_cohorts = routes.COHORTS[:-1]
        cls.current = root / f"evidence/s05/native-route-pairs-{cls.fixture_cohorts[-1][0][:8]}"
        cls.archive = root / 'evidence/s05/native-route-pairs-c1ee97d7'

    def test_pinned_observations(self):
        with patch.object(routes, 'COHORTS', self.fixture_cohorts):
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


@unittest.skipUnless(sys.platform == 'linux', 'the route collector requires Linux namespaces')
class RouteCollectorTests(unittest.TestCase):
    def test_failed_pass_waits_for_peer_and_skips_comparison(self):
        """Use a barrier so a serial collector or an early return cannot pass."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / 'tools/reference/capture_native_route_pairs.sh'
            script.parent.mkdir(parents=True)
            script.write_bytes((routes.ROOT / script.relative_to(root)).read_bytes())

            def stub(name, body):
                path = root / name
                path.write_text('#!/bin/bash\nset -eu\n' + body)
                path.chmod(0o700)

            stub('git', 'if [[ $1 == rev-parse ]]; then echo 12345678; fi')
            stub('cargo', '''
mkdir -p "$CARGO_TARGET_DIR"/{debug,release}
case "$*" in
    *fixture-roots*) echo iterative > "$CARGO_TARGET_DIR/release/tdnsd" ;;
    *resolver-spike*) echo peer > "$CARGO_TARGET_DIR/debug/tdns-resolver-spike" ;;
    *) echo stock > "$CARGO_TARGET_DIR/release/tdnsd" ;;
esac
''')
            stub('unshare', '''
wait_for_peer() {
    for attempt in {1..100}; do
        if test -f "$1"; then return; fi
        sleep 0.02
    done
    exit 3
}
case "${!#}" in
    *nxdomain-a.json)
        touch started-a
        wait_for_peer started-b
        echo 'A failed'
        exit 1 ;;
    *nxdomain-b.json)
        touch started-b
        wait_for_peer started-a ;;
    */stock) echo "$PWD/started-b" ;;
    *ecs-b.json) echo 'B finished' ;;
    *) exit 2 ;;
esac
''')
            stub('python3', 'touch compared')
            result = subprocess.run(['bash', str(script)], capture_output=True, text=True, timeout=10,
                                    env=os.environ | {'PATH': f'{root}:{os.environ["PATH"]}'})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('A failed', result.stderr)
            self.assertIn('B finished', result.stderr)
            self.assertFalse((root / 'compared').exists())
            work, = (root / '.reference').glob('native-route-pairs.*')
            target = root / '.reference/native-route-target'
            self.assertTrue(target.is_dir())
            for role in ('stock', 'iterative', 'peer'):
                self.assertEqual((work / role).read_text().strip(), role)
            # Later Cargo invocations can replace both output paths.
            (target / 'release/tdnsd').write_text('rebuilt')
            (target / 'debug/tdns-resolver-spike').write_text('rebuilt')
            subprocess.run(['sha256sum', '--check', str(work / 'executables')],
                           check=True, capture_output=True)
