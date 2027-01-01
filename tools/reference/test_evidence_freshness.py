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

    def test_excluded_incidental_files_do_not_stale_a_broad_input(self):
        self.registry['campaigns'][0]['exclude_inputs'] = ['crates/generated.rs']
        (self.root / 'crates/generated.rs').write_text('observer helper')
        self.commit()
        result = self.result()
        self.assertEqual(result['status'], 'unchanged_inputs')
        self.assertEqual(result['changed'], [])

        (self.root / 'crates/owner.rs').write_text('measured runtime owner')
        self.commit()
        result = self.result()
        self.assertEqual(result['status'], 'requalification_required')
        self.assertEqual(result['changed'], ['crates/owner.rs'])

    def test_directory_exclusion_covers_nested_test_inputs_only(self):
        excluded = self.root / 'crates/tests/fixture.rs'
        excluded.parent.mkdir(parents=True)
        excluded.write_text('synthetic integration-test source')
        (excluded.parent / 'fixture.bin').write_bytes(b'synthetic test data')
        campaign = self.registry['campaigns'][0]
        campaign['exclude_inputs'] = ['crates/tests']
        self.commit()
        self.assertEqual(self.result()['status'], 'unchanged_inputs')

        (self.root / 'crates/source.rs').write_text('runtime source changed')
        self.commit()
        result = self.result()
        self.assertEqual(result['status'], 'requalification_required')
        self.assertEqual(result['changed'], ['crates/source.rs'])

    def test_exclusions_are_per_campaign_and_do_not_hide_exact_inputs(self):
        filtered = self.registry['campaigns'][0]
        filtered['exclude_inputs'] = ['crates/generated.rs']
        unfiltered = dict(filtered, id='unfiltered', exclude_inputs=[])
        self.registry['campaigns'].append(unfiltered)
        (self.root / 'crates/generated.rs').write_text('observer helper')
        self.commit()
        filtered_result, unfiltered_result = assess(self.root, self.registry)['campaigns']
        self.assertEqual(filtered_result['status'], 'unchanged_inputs')
        self.assertEqual(unfiltered_result['changed'], ['crates/generated.rs'])

        filtered['inputs'] = ['crates/generated.rs', 'crates', 'Cargo.lock']
        with self.assertRaisesRegex(ValueError, 'cannot be excluded'):
            self.result()

    def test_exclusions_must_be_unique_and_under_a_broad_input(self):
        for excluded in (
            ['../outside'], ['elsewhere/file'], ['crates/*'],
            ['crates/generated.rs', 'crates/generated.rs'],
        ):
            self.registry['campaigns'][0]['exclude_inputs'] = excluded
            with self.subTest(excluded=excluded), self.assertRaises(ValueError):
                self.result()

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

    def test_scoped_exclusions_remove_incidental_nested_inputs(self):
        collector = 'tools/decision-coverage/independent_collector.py'
        target = self.root / collector
        target.parent.mkdir(parents=True)
        target.write_text('synthetic collector')
        self.commit()

        campaign = self.registry['campaigns'][0]
        campaign['inputs'] = ['tools/decision-coverage']
        campaign['exclude_inputs'] = [collector]
        result = self.result(working_tree=False)
        self.assertEqual(result['status'], 'unchanged_inputs')
        self.assertEqual(result['changed'], [])

    def test_scoped_exclusions_cannot_hide_exact_inputs_or_escape_scope(self):
        campaign = self.registry['campaigns'][0]
        campaign['inputs'] = ['tools/decision-coverage']
        campaign['exclude_inputs'] = ['tools/perf/independent_collector.py']
        with self.assertRaisesRegex(ValueError, 'outside campaign input directories'):
            self.result(working_tree=False)

        campaign['inputs'] = ['tools/decision-coverage/independent_collector.py']
        campaign['exclude_inputs'] = ['tools/decision-coverage/independent_collector.py']
        with self.assertRaisesRegex(ValueError, 'campaign input cannot be excluded'):
            self.result(working_tree=False)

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
    @classmethod
    def setUpClass(cls):
        cls.campaigns = json.loads(evidence_freshness.REGISTRY.read_bytes())['campaigns']
        cls.inputs = {row['id']: row['inputs'] for row in cls.campaigns}

    def check_inputs(self, name, paths):
        """A literal file or a registered parent directory must cover every dependency."""
        with self.subTest(campaign=name):
            self.assertTrue(paths)
            missing = sorted(path for path in paths if not any(
                path == item or path.startswith(item + '/') for item in self.inputs[name]))
            self.assertEqual(missing, [])

    def test_checkers_and_shared_guards_are_registered(self):
        for row in self.campaigns:
            self.check_inputs(row['id'], [row['checker']])
        for name in ('transport-release-harness', 'transport-receive-harness',
                     'transport-listener-tls-current'):
            self.check_inputs(name, ['tools/reference/runtime_qualification.py',
                                     'tools/reference/compare_policy_lists.py',
                                     'tools/reference/reviewed_evidence.py'])
        self.check_inputs('s03-udp-wire-limits', ['tools/reference/runtime_source.py',
                                                'tools/reference/compare_policy_lists.py',
                                                'tools/reference/policy_report_wire.py'])
        self.check_inputs('s04-policy-feed', [
            'evidence/s03/current-refresh-b882dd79/inventory.json.gz',
        ])
        self.check_inputs('s05-adaptive-health-regressions', ['tools/reference/compare_policy_lists.py'])

    def test_every_s03_selector_consumer_tracks_the_selected_cohort(self):
        selector_path = 'evidence/s03/current-cohort.json'
        selector = json.loads((evidence_freshness.ROOT / selector_path).read_bytes())
        expected = {
            'transport-inventory', 'transport-mapping', 'transport-admission-options',
            'transport-ecs-maximum', 'transport-listener', 'transport-http',
            'quiescence-copies', 's04-policy-feed',
        }
        consumers = {row['id'] for row in self.campaigns if selector_path in row['inputs']}
        self.assertEqual(consumers, expected)
        for campaign in self.campaigns:
            if campaign['id'] in expected:
                self.assertIn(selector['folder'], campaign['inputs'], campaign['id'])

    def test_dnscrypt_ownership_registers_runtime_observer_archives_and_workflow(self):
        from runtime_source import SOURCE_PATHS
        from verify_dnscrypt_resources import FOLDER, ROOT, SOURCES

        self.check_inputs('q046-dnscrypt-ownership', [
            *SOURCE_PATHS, *SOURCES,
            FOLDER.relative_to(ROOT).as_posix(),
            (FOLDER.parent / 'dnscrypt-ownership-f743a539').relative_to(ROOT).as_posix(),
            (FOLDER.parent / 'dnscrypt-ownership-f61434e2').relative_to(ROOT).as_posix(),
            (FOLDER.parent / 'dnscrypt-ownership-83de0832').relative_to(ROOT).as_posix(),
            (FOLDER.parent / 'dnscrypt-ownership-eed03bdb').relative_to(ROOT).as_posix(),
            'tools/reference/runtime_qualification.py', 'tools/reference/committed_sources.py',
            'tools/reference/compare_policy_lists.py', '.github/workflows/verify.yml',
            '.github/workflows/q046-resource-capture.yml',
            '.github/actions/cargo-downloads/action.yml',
        ])

    def test_shared_workflow_actions_are_registered_with_their_callers(self):
        for campaign, workflow in (
                ('native-admission', 'native-cache-capture'), ('cache-state', 'native-cache-capture'),
                ('s05-native-route-pairs', 'native-route-capture'), ('q042-shared-host-performance-history', 'verify')):
            self.check_inputs(campaign, [f'.github/workflows/{workflow}.yml',
                                         '.github/actions/cargo-downloads/action.yml',
                                         '.github/actions/reference-python/action.yml'])

    def test_transport_inventory_and_harness_archives(self):
        import verify_s03_listener_tls_harness
        import verify_s03_receive_harness
        import verify_s03_refresh_inventory as inventory
        import verify_s03_release_harness

        root = evidence_freshness.ROOT
        folders = [inventory.REPORT.parent, *(folder for folder, _ in inventory.ARCHIVES)]
        self.check_inputs('transport-inventory', [folder.relative_to(root).as_posix() for folder in folders])
        self.check_inputs('transport-inventory', [
            '.github/workflows/s03-inventory-capture.yml',
            '.github/actions/cargo-downloads/action.yml',
        ])
        self.check_inputs('transport-mapping', [
            '.github/workflows/s03-inventory-capture.yml',
            '.github/actions/cargo-downloads/action.yml',
        ])
        for name, checker in (('transport-release-harness', verify_s03_release_harness),
                              ('transport-receive-harness', verify_s03_receive_harness),
                              ('transport-listener-tls-current', verify_s03_listener_tls_harness)):
            folders = [path for path in vars(checker).values()
                       if isinstance(path, Path) and path.parent == root / 'evidence/s03']
            self.check_inputs(name, [(folder / part).relative_to(root).as_posix()
                                     for folder in folders for part in ('a.json', 'b.json')])

    def test_archived_builds_include_shared_parents_and_schedules(self):
        """Derive prior manifests from tracked submissions independently of the registry."""
        import verify_forwarder_trials
        import verify_forwarder_process_matrix

        root = evidence_freshness.ROOT
        tracked = subprocess.check_output(['git', 'ls-files', '--', 'evidence/s05', 'evidence/s06'],
                                          cwd=root, text=True).splitlines()
        for name, prefix, paired in (
            ('native-admission', 's05/admission-cache-', False),
            ('cache-state', 's05/cache-state-', False),
            ('authority-routing', 's06/native-integration-', False),
            ('forwarding-index', 's05/forwarding-index-', True),
            ('doq-views', 's05/doq-views-', True),
            ('cache-maintenance', 's05/cache-maintenance-', True),
        ):
            reports = [path for path in tracked if path.startswith('evidence/' + prefix)
                       and path.endswith('/report.json')]
            required = set(reports)
            for path in reports:
                required.update(json.loads((root / path).read_bytes())['build']['source_sha256'])
                if paired:
                    required.add(str(Path(path).with_name('inputs.json')))
            self.check_inputs(name, required)

        archive = verify_forwarder_trials.ARCHIVE.relative_to(root).as_posix()
        forward = {path for path in tracked if path.endswith('.json') and path.startswith(
            ('evidence/s05/integrated-forwarder-', archive + '/'))}
        for path in sorted(forward):
            if path.endswith('/build.json'):
                forward.update(json.loads((root / path).read_bytes()).get('inputs_sha256', {}))
        forward.update(f'evidence/s05/denial-current-fde05d41/{name}.json'
                       for name in ('candidate-a', 'candidate-b', 'comparison'))
        forward.update(f'evidence/s05/denial-current-22c13e01/{name}.json'
                       for name in ('candidate-a', 'candidate-b', 'comparison'))
        current_matrix = verify_forwarder_process_matrix.FOLDER
        self.check_inputs('integrated-forwarder', [current_matrix.relative_to(root).as_posix()])
        self.check_inputs('integrated-forwarder', [
            'technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv'])
        forward.update(path.relative_to(root).as_posix()
                       for path in current_matrix.rglob('*') if path.is_file())
        self.check_inputs('integrated-forwarder', forward)

    def test_frozen_inputs_used_outside_build_manifests(self):
        core = 'evidence/s04/core-wire-reference.json'
        forwarding = 'evidence/s04/forwarding-reference.json'
        reuse = 'evidence/s05/resolver-doq-reuse-reference.json'
        reproduction = 'evidence/s00/review-2026-12-15/reproduction.json'
        self.check_inputs('s03-udp-wire-limits', [core])
        self.check_inputs('native-admission', [core, reproduction])
        self.check_inputs('integrated-forwarder', [core, forwarding, reproduction])
        self.check_inputs('authority-routing', [core, forwarding])
        self.check_inputs('doq-views', [forwarding, reuse])
        self.check_inputs('cache-maintenance', [
            core, reuse, 'evidence/s05/resolver-cache-admission-reference.json',
            'evidence/s05/resolver-doq-reuse-inputs.json', 'evidence/s05/resolver-doq-views-inputs.json',
            'evidence/s05/resolver-doq-views-reference.json'])
        self.check_inputs('cache-state', [
            f'evidence/s05/resolver-{case}-{part}.json'
            for case in ('ecs-private-source', 'ecs-v6-cap-wire', 'views') for part in ('inputs', 'reference')])

    def test_native_fin_inputs_cover_each_execution_and_its_producers(self):
        root = evidence_freshness.ROOT
        executions = sorted(root.glob('evidence/s05/native-doh-fin-*/execution.json'))
        self.assertTrue(executions)
        for path in executions:
            record = json.loads(path.read_bytes())
            with self.subTest(cohort=path.parent.name):
                self.check_inputs('s05-doh-fin-native-comparison', [
                    path.parent.relative_to(root).as_posix(), *record['source_sha256'],
                    record['rust_qualification']['record']])

    def test_handoff_inputs_cover_archives_and_recorded_dependencies(self):
        import gzip
        import verify_authority_handoff
        import verify_denial_handoff
        import verify_insecure_child
        from runtime_source import SOURCE_PATHS

        root = evidence_freshness.ROOT
        for name, checker in (('authority-handoff', verify_authority_handoff),
                              ('denial-handoff', verify_denial_handoff),
                              ('insecure-child', verify_insecure_child)):
            with self.subTest(campaign=name):
                record = json.loads(gzip.decompress(checker.REPORT.read_bytes()))
                required = [str(checker.REPORT.relative_to(root)), *record['sources'], *SOURCE_PATHS]
                self.check_inputs(name, required)

        for name, checker in (('denial-handoff', verify_denial_handoff),
                              ('insecure-child', verify_insecure_child)):
            for cohort in checker.COHORTS.values():
                required = [cohort.report]
                if hasattr(cohort, 'build'):
                    required.append(cohort.build)
                for path in required:
                    relative = path.relative_to(root).as_posix()
                    with self.subTest(campaign=name, archive=relative):
                        self.check_inputs(name, [relative])

    def test_waiter_matrix_archives_and_registry_cover_every_submitted_pair(self):
        """Find dropped archives from tracked pairs, then check every recorded build dependency."""
        import verify_native_waiter_lifecycle
        import verify_waiter_deadlines
        import verify_waiter_retry_deadlines

        root = evidence_freshness.ROOT
        for name, checker in (('native-lifecycle', verify_native_waiter_lifecycle),
                              ('caller-deadlines', verify_waiter_deadlines),
                              ('waiter-retry', verify_waiter_retry_deadlines)):
            with self.subTest(campaign=name):
                prefix = checker.ARCHIVE_FOLDER.relative_to(root).as_posix()
                submitted = set(subprocess.check_output(
                    ['git', 'ls-files', '--', prefix + '*/inputs.json', prefix + '*/report.json'],
                    cwd=root, text=True).splitlines())
                self.assertNotIn(checker.FOLDER, checker.ARCHIVES)
                additional = getattr(checker, 'ADDITIONAL_CURRENT', {})
                self.assertTrue(set(additional).isdisjoint(checker.ARCHIVES))
                self.assertNotIn(checker.FOLDER, additional)
                folders = [checker.FOLDER, *additional, *checker.ARCHIVES]
                expected = {(folder / file).relative_to(root).as_posix()
                            for folder in folders for file in ('inputs.json', 'report.json')}
                self.assertEqual(submitted, expected)
                for folder in folders:
                    report = json.loads((folder / 'report.json').read_bytes())
                    expected.update(report['build']['source_sha256'])
                self.check_inputs(name, expected)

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
            self.check_inputs(name, report['build']['source_sha256'])
        folder = verify_forwarder_trials.FOLDER
        forward = json.loads((folder / 'build.json').read_bytes())
        required = set(forward['inputs_sha256'])
        for part in 'ab':
            signed = json.loads((folder / f'integrated-{part}.json').read_bytes())
            denial = json.loads((folder / f'candidate-{part}.json').read_bytes())
            required.update(signed['source_sha256'])
            required.update(signed['fixtures_sha256'])
            required.update(denial['provenance']['source_sha256'])
        self.check_inputs('integrated-forwarder', required)
        for name, report, field in (
            ('transport-mapping', 'mapping-dispositions.json', 'tool_sha256'),
            ('transport-admission-options', 'client-admission-cli.json', 'helper_sha256'),
            ('transport-listener', 'listener-socket.json', 'helper_sha256'),
            ('transport-http', 'http-physical.json', 'sources'),
        ):
            self.check_inputs(name, json.loads((CURRENT / report).read_bytes())[field])
