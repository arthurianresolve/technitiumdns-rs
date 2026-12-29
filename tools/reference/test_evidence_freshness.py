import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import evidence_freshness
from evidence_freshness import assess


class FreshnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Copy a tiny committed fixture, including its index, to keep mutations
        # and branch history private to each test without repeating git init.
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.seed = Path(directory.name)

        def git(*args):
            return subprocess.check_output(['git', *args], cwd=cls.seed, text=True)

        git('init', '-q')
        git('config', 'user.email', 'synthetic@example.invalid')
        git('config', 'user.name', 'Synthetic test')
        (cls.seed / 'crates').mkdir()
        (cls.seed / 'crates/source.rs').write_text('baseline')
        (cls.seed / 'Cargo.lock').write_text('baseline lock')
        (cls.seed / '.gitignore').write_text('.cargo/\n')
        git('add', '.')
        git('commit', '-qm', 'synthetic fixture')
        cls.base = git('rev-parse', 'HEAD').strip()

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = shutil.copytree(self.seed, Path(directory.name) / 'repo')
        self.registry = {'schema': 1, 'campaigns': [{
            'id': 'synthetic', 'slice': 'S00', 'cases': ['S00-BUILD-001'],
            'baseline': self.base, 'inputs': ['crates', 'Cargo.lock'], 'checker': 'fixture',
        }]}

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.root, text=True)

    def commit(self):
        self.git('add', '.')
        self.git('commit', '-qm', 'synthetic fixture')

    def result(self, **kwargs):
        return assess(self.root, self.registry, **kwargs)['campaigns'][0]

    def test_self_recording_baseline_preserves_all_other_input_checks(self):
        path = self.root / evidence_freshness.REGISTRY_PATH
        path.parent.mkdir()
        campaign = self.registry['campaigns'][0]
        campaign['inputs'].append('evidence')
        path.write_text(json.dumps(self.registry))
        self.commit()
        campaign['baseline'] = self.git('rev-parse', 'HEAD').strip()
        path.write_text(json.dumps(self.registry))
        self.assertIn(evidence_freshness.REGISTRY_PATH, self.result()['uncommitted'])
        self.commit()
        result = self.result()
        self.assertEqual(result['status'], 'unchanged_inputs')
        self.assertEqual(result['baseline_update'], evidence_freshness.REGISTRY_PATH)
        (path.parent / 'observations').write_text('new capture')
        self.commit()
        self.assertEqual(self.result()['changed'], ['evidence/observations'])
        campaign['checker'] = 'another checker'
        path.write_text(json.dumps(self.registry))
        self.commit()
        self.assertIn(evidence_freshness.REGISTRY_PATH, self.result()['changed'])

    def test_self_update_cannot_hide_a_second_campaign_change(self):
        path = self.root / evidence_freshness.REGISTRY_PATH
        path.parent.mkdir()
        first = self.registry['campaigns'][0]
        second = dict(first, id='other', inputs=['evidence'])
        self.registry['campaigns'].append(second)
        path.write_text(json.dumps(self.registry))
        self.commit()
        second['baseline'] = self.git('rev-parse', 'HEAD').strip()
        path.write_text(json.dumps(self.registry))
        self.commit()
        self.assertEqual(assess(self.root, self.registry)['campaigns'][1]['status'], 'unchanged_inputs')
        first['baseline'] = second['baseline']
        path.write_text(json.dumps(self.registry))
        self.commit()
        result = assess(self.root, self.registry)['campaigns'][1]
        self.assertEqual(result['changed'], [evidence_freshness.REGISTRY_PATH])
        self.assertEqual(result['status'], 'requalification_required')

    def test_equal_commits_and_unrelated_document_changes(self):
        self.assertEqual(self.result()['status'], 'unchanged_inputs')
        (self.root / 'notes.md').write_text('unrelated')
        self.commit()
        self.assertEqual(self.result()['status'], 'unchanged_inputs')

    def test_shared_trees_keep_separate_scopes_and_refresh_between_calls(self):
        first = self.registry['campaigns'][0]
        self.registry['campaigns'].append(dict(first, id='other', inputs=['new dir', 'absent']))
        (self.root / 'new dir').mkdir()
        (self.root / 'new dir/file').write_text('added')
        self.commit()
        with patch.object(evidence_freshness, 'git', wraps=evidence_freshness.git) as calls:
            results = assess(self.root, self.registry, working_tree=False)['campaigns']
        self.assertEqual(sum(call.args[1] == 'ls-tree' for call in calls.call_args_list), 2)
        self.assertEqual(results[0]['status'], 'unchanged_inputs')
        self.assertEqual(results[1]['missing_inputs'], ['absent'])
        self.assertEqual(results[1]['changed'], ['new dir/file'])
        (self.root / 'absent').write_text('now tracked')
        self.commit()
        later = assess(self.root, self.registry, working_tree=False)['campaigns']
        self.assertEqual(later[1]['missing_inputs'], [])
        self.assertEqual(later[1]['changed'], ['absent', 'new dir/file'])

    def test_repeated_queries_share_git_work_without_leaking_dirty_paths(self):
        first = self.registry['campaigns'][0]
        self.registry['campaigns'].extend([
            dict(first, id='same'),
            dict(first, id='other', inputs=['Cargo.lock']),
        ])
        (self.root / 'crates/source.rs').write_text('changed')
        (self.root / 'crates/new.rs').touch()
        (self.root / '.cargo').mkdir()
        (self.root / '.cargo/config.toml').touch()
        with patch.object(evidence_freshness, 'git', wraps=evidence_freshness.git) as calls:
            results = assess(self.root, self.registry)['campaigns']
        queries = [call.args for call in calls.call_args_list]
        self.assertEqual(len(queries), len(set(queries)))
        self.assertEqual(sum(args[1] == 'diff' for args in queries), 1)
        self.assertEqual(sum('--others' in args and '--ignored' not in args for args in queries), 1)
        self.assertEqual(results[0]['uncommitted'],
                         ['.cargo/config.toml', 'crates/new.rs', 'crates/source.rs'])
        self.assertEqual(results[0]['uncommitted'], results[1]['uncommitted'])
        self.assertEqual(results[2]['uncommitted'], ['.cargo/config.toml'])
        (self.root / 'crates/new.rs').unlink()
        self.assertNotIn('crates/new.rs', self.result()['uncommitted'])

    def test_renamed_inputs_reopen_both_scopes_without_prefix_collisions(self):
        first = self.registry['campaigns'][0]
        self.registry['campaigns'].append(dict(first, id='other', inputs=['crates-old']))
        (self.root / 'crates-old').mkdir()
        (self.root / 'crates/source.rs').rename(self.root / 'crates-old/source.rs')
        self.commit()
        (self.root / 'crates-old/extra').touch()
        (self.root / 'Cargo.lock.backup').touch()
        with patch.object(evidence_freshness, 'git', wraps=evidence_freshness.git) as calls:
            old, new = assess(self.root, self.registry)['campaigns']
        self.assertEqual(old['changed'], ['crates/source.rs'])
        self.assertEqual(new['changed'], ['crates-old/source.rs'])
        self.assertEqual(old['uncommitted'], [])
        self.assertEqual(new['uncommitted'], ['crates-old/extra'])
        self.assertEqual(sum(call.args[1] == 'diff' for call in calls.call_args_list), 2)

    def test_runtime_changes_include_exact_files(self):
        (self.root / 'crates/source.rs').write_text('changed')
        self.commit()
        result = self.result()
        self.assertEqual(result['status'], 'requalification_required')
        self.assertEqual(result['changed'], ['crates/source.rs'])

    def test_dirty_and_staged_inputs_are_both_reported(self):
        (self.root / 'Cargo.lock').write_text('changed lock')
        self.git('add', 'Cargo.lock')
        (self.root / 'crates/source.rs').unlink()
        self.assertEqual(self.result()['uncommitted'], ['Cargo.lock', 'crates/source.rs'])

    def test_new_source_and_ignored_cargo_config(self):
        (self.root / 'crates/new.rs').write_text('new')
        (self.root / '.cargo').mkdir()
        (self.root / '.cargo/config.toml').write_text('[build]\n')
        self.assertEqual(self.result()['uncommitted'], ['.cargo/config.toml', 'crates/new.rs'])

    def test_fixed_snapshot_can_exclude_working_tree(self):
        (self.root / 'crates/source.rs').unlink()
        self.assertEqual(self.result(candidate=self.base, working_tree=False)['status'],
                         'unchanged_inputs')

    def test_missing_or_glob_input_cannot_silently_certify_freshness(self):
        for path in ['missing-input', 'crates/*']:
            self.registry['campaigns'][0]['inputs'] = [path]
            self.assertEqual(self.result()['missing_inputs'], [path])
            self.assertEqual(self.result()['status'], 'requalification_required')

    def test_missing_revision_is_an_error(self):
        self.registry['campaigns'][0]['baseline'] = 'missing-revision'
        with self.assertRaises(subprocess.CalledProcessError):
            self.result()

    def test_registry_rejects_duplicate_ids_and_pathspecs(self):
        self.registry['campaigns'] *= 2
        with self.assertRaises(ValueError):
            self.result()
        self.registry['campaigns'].pop()
        for invalid in [[], ['../outside'], [':(exclude)crates'], ['/outside'], ['crates//file']]:
            self.registry['campaigns'][0]['inputs'] = invalid
            with self.assertRaises(ValueError):
                self.result()

    def test_report_is_json_without_acceptance_claim(self):
        report = json.loads(json.dumps(assess(self.root, self.registry)))
        self.assertFalse(any('accepted' in key for key in report))
        self.assertEqual(report['campaigns'][0]['baseline'], self.base)


class TransportHarnessInputs(unittest.TestCase):
    def test_registered_harnesses_include_the_full_validated_runtime(self):
        from runtime_source import SOURCE_PATHS

        campaigns = json.loads(evidence_freshness.REGISTRY.read_bytes())['campaigns']
        inputs = {campaign['id']: campaign['inputs'] for campaign in campaigns}
        for name in ('transport-release-harness', 'transport-receive-harness',
                     'transport-listener-tls-current'):
            with self.subTest(campaign=name):
                self.assertFalse(set(SOURCE_PATHS).difference(inputs[name]))

class CampaignManifestInputs(unittest.TestCase):
    def test_handoff_inputs_cover_archives_and_recorded_dependencies(self):
        import gzip
        import verify_authority_handoff
        import verify_denial_handoff
        import verify_insecure_child
        from runtime_source import SOURCE_PATHS

        campaigns = json.loads(evidence_freshness.REGISTRY.read_bytes())['campaigns']
        inputs = {row['id']: row['inputs'] for row in campaigns}
        root = evidence_freshness.ROOT
        for name, checker in (('authority-handoff', verify_authority_handoff),
                              ('denial-handoff', verify_denial_handoff),
                              ('insecure-child', verify_insecure_child)):
            with self.subTest(campaign=name):
                record = json.loads(gzip.decompress(checker.REPORT.read_bytes()))
                required = [str(checker.REPORT.relative_to(root)), *record['sources'], *SOURCE_PATHS]
                missing = [path for path in required if not any(
                    path == item or path.startswith(item + '/') for item in inputs[name])]
                self.assertEqual(missing, [])

        for name, checker in (('denial-handoff', verify_denial_handoff),
                              ('insecure-child', verify_insecure_child)):
            for cohort in checker.COHORTS.values():
                required = [cohort.report]
                if hasattr(cohort, 'build'):
                    required.append(cohort.build)
                for path in required:
                    relative = path.relative_to(root).as_posix()
                    with self.subTest(campaign=name, archive=relative):
                        self.assertTrue(any(relative == item or relative.startswith(item + '/')
                                            for item in inputs[name]))

    def test_waiter_matrix_archives_and_registry_cover_every_submitted_pair(self):
        """Find dropped archives from tracked pairs, then check every recorded build dependency."""
        import verify_native_waiter_lifecycle
        import verify_waiter_deadlines
        import verify_waiter_retry_deadlines

        root = evidence_freshness.ROOT
        campaigns = json.loads(evidence_freshness.REGISTRY.read_bytes())['campaigns']
        inputs = {row['id']: row['inputs'] for row in campaigns}
        for name, checker in (('native-lifecycle', verify_native_waiter_lifecycle),
                              ('caller-deadlines', verify_waiter_deadlines),
                              ('waiter-retry', verify_waiter_retry_deadlines)):
            with self.subTest(campaign=name):
                prefix = checker.ARCHIVE_FOLDER.relative_to(root).as_posix()
                submitted = set(subprocess.check_output(
                    ['git', 'ls-files', '--', prefix + '*/inputs.json', prefix + '*/report.json'],
                    cwd=root, text=True).splitlines())
                self.assertNotIn(checker.FOLDER, checker.ARCHIVES)
                folders = [checker.FOLDER, *checker.ARCHIVES]
                expected = {(folder / file).relative_to(root).as_posix()
                            for folder in folders for file in ('inputs.json', 'report.json')}
                self.assertEqual(submitted, expected)
                for folder in folders:
                    report = json.loads((folder / 'report.json').read_bytes())
                    expected.update(report['build']['source_sha256'])
                missing = sorted(path for path in expected if not any(
                    path == item or path.startswith(item + '/') for item in inputs[name]))
                self.assertEqual(missing, [])

    def test_registered_inputs_cover_submitted_build_manifests(self):
        import cache_maintenance_evidence
        import doq_views_evidence
        import native_integration_evidence
        import verify_admission_cache_refresh
        import verify_cache_state_refresh
        import verify_forwarder_trials
        import verify_forwarding_index
        import verify_native_waiter_lifecycle
        import verify_waiter_deadlines
        import verify_waiter_retry_deadlines
        from s03_cohort import CURRENT

        campaigns = json.loads(evidence_freshness.REGISTRY.read_bytes())['campaigns']
        inputs = {row['id']: row['inputs'] for row in campaigns}

        def check(name, paths):
            with self.subTest(campaign=name):
                self.assertTrue(paths)
                missing = [path for path in paths if not any(
                    path == item or path.startswith(item + '/') for item in inputs[name])]
                self.assertEqual(missing, [])

        for name, checker in (
            ('native-lifecycle', verify_native_waiter_lifecycle),
            ('native-admission', verify_admission_cache_refresh),
            ('authority-routing', native_integration_evidence),
            ('caller-deadlines', verify_waiter_deadlines),
            ('forwarding-index', verify_forwarding_index),
            ('waiter-retry', verify_waiter_retry_deadlines),
            ('doq-views', doq_views_evidence),
            ('cache-maintenance', cache_maintenance_evidence),
            ('cache-state', verify_cache_state_refresh),
        ):
            report = json.loads((checker.FOLDER / 'report.json').read_bytes())
            check(name, report['build']['source_sha256'])
        forward = json.loads((verify_forwarder_trials.FOLDER / 'build.json').read_bytes())
        check('integrated-forwarder', forward['inputs_sha256'])
        check('integrated-forwarder', [p.relative_to(evidence_freshness.ROOT).as_posix()
                                        for p in verify_forwarder_trials.FOLDER.glob('*.json')])
        for name, report, field in (
            ('transport-mapping', 'mapping-dispositions.json', 'tool_sha256'),
            ('transport-admission-options', 'client-admission-cli.json', 'helper_sha256'),
            ('transport-listener', 'listener-socket.json', 'helper_sha256'),
            ('transport-http', 'http-physical.json', 'sources'),
        ):
            check(name, json.loads((CURRENT / report).read_bytes())[field])
