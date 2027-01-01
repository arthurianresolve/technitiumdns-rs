"""Campaign diagnosis must preserve failures and never infer deployment credit."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

import replay_campaigns as campaigns


def row(name):
    return dict(id=name, checker=campaigns.COMMANDS.get(name, 'tools/reference/verify_example.py'),
                status='requalification_required', missing_inputs=[])


class CampaignReplayTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(redirect_stderr(io.StringIO()))

    def test_registered_checks_are_addressable_and_restricted_to_owned_tools(self):
        for item in json.loads(campaigns.REGISTRY.read_bytes())['campaigns']:
            with self.subTest(name=item['id']):
                campaigns.command(item)
                self.assertTrue((campaigns.ROOT / item['checker']).is_file())
        for path in ('../outside.py', '/tmp/tool.py', 'tools/reference/../other.py', 'tools/reference/x;exit.py'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                campaigns.command(dict(row('fixture'), checker=path))
        with self.assertRaises(ValueError):
            campaigns.command(dict(row(campaigns.DEPLOYMENT), checker='tools/reference/example.py'))

    def test_s03_destination_campaign_replays_its_record_without_recapturing(self):
        item = row(campaigns.S03_DESTINATION)
        self.assertEqual(
            campaigns.command(item),
            [sys.executable, '-B', campaigns.S03_DESTINATION_CHECKER,
             '--replay', campaigns.S03_DESTINATION_RECORD],
        )
        with self.assertRaisesRegex(ValueError, 'unexpected checker'):
            campaigns.command(dict(item, checker='qualification/other.py'))

    def test_q046_native_snapshot_campaign_replays_integrated_profiles(self):
        item = row(campaigns.Q046_NATIVE_SNAPSHOT)
        self.assertEqual(
            campaigns.command(item),
            [sys.executable, '-B', campaigns.Q046_NATIVE_SNAPSHOT_CHECKER, '--replay'],
        )
        with self.assertRaisesRegex(ValueError, 'unexpected checker'):
            campaigns.command(dict(item, checker='tools/reference/verify_example.py'))

    def test_s04_policy_campaign_uses_its_requalification_exit_contract(self):
        item = row(campaigns.S04_POLICY)
        self.assertEqual(item['checker'], campaigns.S04_POLICY_CHECKER)
        self.assertEqual(campaigns.command(item),
                         [sys.executable, '-B', campaigns.S04_POLICY_CHECKER])
        stale = subprocess.CompletedProcess([], 3, '{"requalification_required": true}', '')
        result, = campaigns.replay([item], Mock(return_value=stale))
        self.assertEqual(result['result'], 'requalification_required')
        with self.assertRaisesRegex(ValueError, 'unexpected checker'):
            campaigns.command(dict(item, checker='tools/reference/other.py'))

    def test_native_cache_campaigns_use_their_archive_aware_replay_mode(self):
        for name, checker in (
            (campaigns.NATIVE_ADMISSION, campaigns.NATIVE_ADMISSION_CHECKER),
            (campaigns.CACHE_STATE, campaigns.CACHE_STATE_CHECKER),
        ):
            with self.subTest(name=name):
                item = row(name)
                self.assertEqual(item['checker'], checker)
                self.assertEqual(campaigns.command(item),
                                 [sys.executable, '-B', checker, '--replay'])
                stale = subprocess.CompletedProcess([], 3, 'archive passed; runtime stale', '')
                result, = campaigns.replay([item], Mock(return_value=stale))
                self.assertEqual(result['result'], 'requalification_required')

    def test_native_route_campaign_reports_stale_capture_as_requalification(self):
        item = row(campaigns.S05_NATIVE_ROUTE)
        self.assertEqual(campaigns.command(item),
                         [sys.executable, '-B', campaigns.S05_NATIVE_ROUTE_CHECKER])
        run = Mock(return_value=subprocess.CompletedProcess([], 3, 'source current: False', ''))
        result, = campaigns.replay([item], run)
        self.assertEqual(result['result'], 'requalification_required')

    def test_q042_udp_turn_campaign_runs_its_registered_offline_suite(self):
        item = row(campaigns.UDP_TURN)
        self.assertEqual(item['checker'], campaigns.UDP_TURN_CHECKER)
        self.assertEqual(
            campaigns.command(item),
            [sys.executable, '-B', campaigns.UDP_TURN_CHECKER],
        )
        with self.assertRaisesRegex(ValueError, 'unexpected checker'):
            campaigns.command(dict(item, checker='tools/perf/other.py'))

    def test_s03_snapshot_copies_only_recorded_local_artifacts(self):
        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / 'source'
            tree = Path(work) / 'snapshot'
            source.mkdir()
            tree.mkdir()
            paths = [
                '.reference/run/build.log',
                'target/release/tdnsd',
                '.reference/run/wildcard.profraw',
                '.reference/run/wildcard.stdout',
                '.reference/run/wildcard.stderr',
            ]
            for index, value in enumerate(paths):
                artifact = source / value
                artifact.parent.mkdir(parents=True, exist_ok=True)
                artifact.write_bytes(f'artifact {index}'.encode())
            record = {
                'build_log': paths[0],
                'binary': paths[1],
                'observations': [{
                    'profile': paths[2], 'stdout': paths[3], 'stderr': paths[4],
                }],
            }

            campaigns.materialize_replay_artifacts(source, tree, record)

            for value in paths:
                with self.subTest(path=value):
                    copied = tree / value
                    self.assertEqual(copied.read_bytes(), (source / value).read_bytes())
                    self.assertFalse(copied.is_symlink())

            with self.assertRaisesRegex(ValueError, 'path is unsafe'):
                campaigns.replay_artifact_paths({
                    'build_log': '../outside', 'binary': paths[1], 'observations': [],
                })
            with self.assertRaisesRegex(ValueError, 'outside local artifact roots'):
                campaigns.replay_artifact_paths({
                    'build_log': 'evidence/unrelated.json', 'binary': paths[1],
                    'observations': [],
                })

    def test_q046_snapshot_copies_only_digest_bound_integrated_artifacts(self):
        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / 'source'
            tree = Path(work) / 'snapshot'
            source.mkdir()
            tree.mkdir()
            target = '.reference/q046/target'
            profiles = '.reference/q046/profiles'
            names = ('zero.profraw', 'udp_owner.profraw', 'tcp_stream.profraw',
                     'tcp_connecting.profraw', 'shutdown_tcp_connecting.profraw')
            binary = Path(target) / 'release/tdnsd'
            binary_path = source / binary
            binary_path.parent.mkdir(parents=True)
            binary_path.write_bytes(b'current instrumented daemon')
            cases = {}
            paths = [binary]
            for name in names:
                path = Path(profiles) / name
                artifact = source / path
                artifact.parent.mkdir(parents=True, exist_ok=True)
                artifact.write_bytes(name.encode())
                cases[name.removesuffix('.profraw')] = {
                    'profile': name,
                    'profile_sha256': hashlib.sha256(artifact.read_bytes()).hexdigest(),
                }
                paths.append(path)
            record = {
                'compiler_environment': {'CARGO_TARGET_DIR': target},
                'profile_directory': profiles,
                'binary_sha256': hashlib.sha256(binary_path.read_bytes()).hexdigest(),
                'cases': cases,
            }

            self.assertEqual(
                {path.as_posix() for path, _ in campaigns.q046_integrated_replay_artifacts(record)},
                {path.as_posix() for path in paths},
            )
            campaigns.materialize_q046_integrated_artifacts(source, tree, record)

            for path in paths:
                with self.subTest(path=path):
                    copied = tree / path
                    self.assertEqual(copied.read_bytes(), (source / path).read_bytes())
                    self.assertFalse(copied.is_symlink())
            with self.assertRaisesRegex(ValueError, 'path is unsafe'):
                campaigns.q046_integrated_replay_artifacts({
                    **record, 'profile_directory': '../outside',
                })
            with self.assertRaisesRegex(ValueError, 'digest differs'):
                campaigns.materialize_q046_integrated_artifacts(
                    source, Path(work) / 'other-snapshot',
                    {**record, 'binary_sha256': '0' * 64},
                )

    def test_failure_does_not_hide_later_results_or_grant_freshness(self):
        run = Mock(side_effect=[subprocess.CompletedProcess([], 1, '', 'stale'),
                                subprocess.CompletedProcess([], 0, '0', ''),
                                subprocess.CompletedProcess([], 0, 'ok', '')])
        results = campaigns.replay([row('first'), row('second'), dict(row('third'), missing_inputs=['file'])], run)
        self.assertEqual([r['result'] for r in results], ['failed', 'passed', 'missing_inputs'])
        self.assertTrue(all(r['inputs'] == 'requalification_required' for r in results))
        self.assertEqual(run.call_count, 3)

    def test_runtime_source_drift_is_requalification_but_other_errors_still_fail(self):
        stale = subprocess.CompletedProcess(
            [], 1, '', f'ValueError: {campaigns.RUNTIME_SOURCE_STALE}')
        broken = subprocess.CompletedProcess([], 1, '', 'ValueError: route pair digest differs')
        results = campaigns.replay([row('stale'), row('broken')],
                                   Mock(side_effect=[stale, broken]))
        self.assertEqual([result['result'] for result in results],
                         ['requalification_required', 'failed'])

    def test_scoped_exit_is_specific_to_requalification_checks(self):
        run = Mock(side_effect=[subprocess.CompletedProcess([], code, '', '')
                                for code in (3, 3, 3, 3, 3, 1, 1)])
        results = campaigns.replay([row('s05-followups'), row(campaigns.INTEGRATED_FORWARDER),
                                    row(campaigns.S04_POLICY), row(campaigns.NATIVE_ADMISSION),
                                    row(campaigns.CACHE_STATE), row('other'),
                                    row('s05-followups')], run)
        self.assertEqual([r['result'] for r in results],
                         ['requalification_required', 'requalification_required',
                          'requalification_required', 'requalification_required',
                          'requalification_required', 'failed', 'failed'])

    def test_history_and_deployment_share_one_check_but_never_share_credit(self):
        for order in ((campaigns.HISTORY, campaigns.DEPLOYMENT), (campaigns.DEPLOYMENT, campaigns.HISTORY)):
            output = json.dumps(dict(target_host_campaign='unqualified', target_qualification_credit=0))
            run = Mock(return_value=subprocess.CompletedProcess([], 0, output, ''))
            result = campaigns.replay([row(name) for name in order], run, jobs=2)
            run.assert_called_once()
            self.assertEqual({r['id']: r['result'] for r in result},
                             {campaigns.HISTORY: 'passed', campaigns.DEPLOYMENT: 'unqualified'})

    def test_parallel_workers_overlap_and_keep_diagnostics_in_order(self):
        barrier = threading.Barrier(2, timeout=5)

        def run(args, **kwargs):
            barrier.wait()
            if 'tools/reference/verify_s05_followups.py' in args:
                self.assertEqual(args[-2:], ['--jobs', '1'])
                return subprocess.CompletedProcess(args, 3, '', 'archive ok')
            return subprocess.CompletedProcess(args, 1, '', 'bad input')

        with redirect_stderr(io.StringIO()) as output:
            results = campaigns.replay([row('s05-followups'), row('other')], run, jobs=2)
        self.assertEqual([r['result'] for r in results], ['requalification_required', 'failed'])
        self.assertLess(output.getvalue().index('archive ok'), output.getvalue().index('bad input'))

    def test_parallel_checks_validate_shared_commands_and_bound_workers(self):
        run = Mock()
        for jobs in (0, 5):
            with self.assertRaises(ValueError):
                campaigns.replay([row('test')], run, jobs=jobs)
        with self.assertRaisesRegex(ValueError, 'unexpected checker'):
            campaigns.replay([row(campaigns.HISTORY), dict(row(campaigns.DEPLOYMENT),
                              checker='tools/reference/example.py')], run, jobs=2)
        run.assert_not_called()

    def test_moving_candidate_cannot_emit_a_report(self):
        with patch.object(campaigns, 'clean_revision', side_effect=['a', 'b']), \
                patch.object(campaigns, 'assess', return_value=dict(campaigns=[row('fixture')])), \
                patch.object(campaigns, 'replay', return_value=[]), patch('sys.argv', ['replay']), \
                redirect_stdout(io.StringIO()) as output, self.assertRaises(SystemExit) as stopped:
            campaigns.main()
        self.assertEqual(stopped.exception.code, 2)
        self.assertEqual(output.getvalue(), '')

    def test_snapshot_keeps_original_commit_and_cleans_up_after_failure(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)

            def git(*args):
                return campaigns.git(root, *args)

            git('init', '--quiet')
            file = root / 'source'
            file.write_text('first')
            git('add', 'source')
            commit = ('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                      'commit', '-qm', 'fixture')
            git(*commit)
            before = campaigns.clean_revision(root)
            with self.assertRaisesRegex(ValueError, 'checker rejected'):
                with campaigns.snapshot(root, before) as tree:
                    file.write_text('second')
                    git(*commit, '-a')
                    self.assertNotEqual(campaigns.clean_revision(root), before)
                    self.assertEqual(campaigns.clean_revision(tree), before)
                    self.assertEqual((tree / 'source').read_text(), 'first')
                    run = Mock(return_value=subprocess.CompletedProcess([], 0, 'ok', ''))
                    campaigns.replay([row('fixture')], run, root=tree)
                    self.assertEqual(run.call_args.kwargs['cwd'], tree)
                    (tree / 'temporary').touch()
                    raise ValueError('checker rejected')
            self.assertFalse(tree.exists())
            self.assertEqual(git('worktree', 'list', '--porcelain').count(b'worktree '), 1)
            self.assertEqual(file.read_text(), 'second')

    def test_snapshot_materializes_archives_omitted_from_sparse_caller(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            def git(*args):
                return campaigns.git(root, *args)

            git('init', '--quiet')
            for name in ('visible/source', 'archive/observation.json'):
                path = root / name
                path.parent.mkdir()
                path.write_text(name)
            git('add', '.')
            git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                'commit', '-qm', 'sparse fixture')
            candidate = campaigns.clean_revision(root)
            git('sparse-checkout', 'set', 'visible')
            selection = git('sparse-checkout', 'list')
            self.assertFalse((root / 'archive/observation.json').exists())
            with campaigns.snapshot(root, candidate) as tree:
                self.assertEqual((tree / 'archive/observation.json').read_text(),
                                 'archive/observation.json')
                self.assertEqual(campaigns.clean_revision(tree), candidate)
            self.assertEqual(git('sparse-checkout', 'list'), selection)
            self.assertFalse((root / 'archive/observation.json').exists())
            self.assertEqual(campaigns.clean_revision(root), candidate)

    def test_snapshot_materializes_hashed_s03_artifacts_without_dirtying_checkout(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)

            def git(*args):
                return campaigns.git(root, *args)

            git('init', '--quiet')
            (root / '.gitignore').write_text('.reference/\ntarget/\n')
            record_path = root / campaigns.S03_DESTINATION_RECORD
            record_path.parent.mkdir(parents=True)
            paths = [
                '.reference/run/build.log',
                'target/release/tdnsd',
                '.reference/run/wildcard.profraw',
                '.reference/run/wildcard.stdout',
                '.reference/run/wildcard.stderr',
            ]
            record_path.write_text(json.dumps({
                'build_log': paths[0],
                'binary': paths[1],
                'observations': [{
                    'profile': paths[2], 'stdout': paths[3], 'stderr': paths[4],
                }],
            }))
            git('add', '.gitignore', campaigns.S03_DESTINATION_RECORD)
            git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                'commit', '-qm', 'record S03 replay artifacts')
            for index, value in enumerate(paths):
                artifact = root / value
                artifact.parent.mkdir(parents=True, exist_ok=True)
                artifact.write_bytes(f'artifact {index}'.encode())
            candidate = campaigns.clean_revision(root)

            with campaigns.snapshot(root, candidate, {campaigns.S03_DESTINATION}) as tree:
                for value in paths:
                    with self.subTest(path=value):
                        self.assertEqual((tree / value).read_bytes(), (root / value).read_bytes())
                self.assertEqual(campaigns.clean_revision(tree), candidate)

            self.assertEqual(campaigns.clean_revision(root), candidate)

    def test_snapshot_materializes_hashed_q046_artifacts_without_dirtying_checkout(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)

            def git(*args):
                return campaigns.git(root, *args)

            git('init', '--quiet')
            (root / '.gitignore').write_text('.reference/\n')
            record_path = root / campaigns.Q046_NATIVE_SNAPSHOT_RECORD
            record_path.parent.mkdir(parents=True)
            target = '.reference/q046/target'
            profiles = '.reference/q046/profiles'
            binary_rel = Path(target) / 'release/tdnsd'
            binary = root / binary_rel
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b'instrumented daemon')
            cases = {}
            artifact_paths = [binary_rel]
            for case, name in (
                ('zero', 'zero.profraw'), ('udp_owner', 'udp_owner.profraw'),
                ('tcp_stream', 'tcp_stream.profraw'), ('tcp_connecting', 'tcp_connecting.profraw'),
                ('shutdown_tcp_connecting', 'shutdown_tcp_connecting.profraw'),
            ):
                path = Path(profiles) / name
                artifact = root / path
                artifact.parent.mkdir(parents=True, exist_ok=True)
                artifact.write_bytes(name.encode())
                artifact_paths.append(path)
                cases[case] = {
                    'profile': name,
                    'profile_sha256': hashlib.sha256(artifact.read_bytes()).hexdigest(),
                }
            record_path.write_text(json.dumps({
                'compiler_environment': {'CARGO_TARGET_DIR': target},
                'profile_directory': profiles,
                'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                'cases': cases,
            }))
            git('add', '.gitignore', campaigns.Q046_NATIVE_SNAPSHOT_RECORD)
            git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                'commit', '-qm', 'record integrated Q046 replay artifacts')
            candidate = campaigns.clean_revision(root)

            with campaigns.snapshot(root, candidate, {campaigns.Q046_NATIVE_SNAPSHOT}) as tree:
                for path in artifact_paths:
                    with self.subTest(path=path):
                        self.assertEqual((tree / path).read_bytes(), (root / path).read_bytes())
                self.assertEqual(campaigns.clean_revision(tree), candidate)

            self.assertEqual(campaigns.clean_revision(root), candidate)
