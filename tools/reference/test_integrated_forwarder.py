"""Rejection controls for source freshness and integrated forwarder attribution."""

import copy
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from runtime_test_fixture import ROOT as WORKSPACE_ROOT, S05_FORWARDER_FIXTURE, recorded_runtime
import runtime_source as source_policy
import verify_integrated_forwarder as integrated
import verify_forwarder_trials as trials


class IntegratedForwarderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # This source-scope requalification is candidate-specific, so exercise
        # it against the committed candidate tree rather than the old capture.
        cls.enterClassContext(recorded_runtime(S05_FORWARDER_FIXTURE, 'verify_forwarder_trials',
                                               'verify_s05_gap_evidence', 'check_signed_ecs_overlap',
                                               'replay_native_ecs_zero_denial', 'verify_integrated_denial_supplement',
                                               'verify_integrated_forwarder',
                                               'verify_forwarder_process_matrix'))
        trials.CURRENT_SOURCE_REQUALIFICATION = (
            WORKSPACE_ROOT / 'evidence/s05/integrated-forwarder-current-source-requalification.json')
        cls.build = integrated.read('build.json')
        cls.previous = json.loads((trials.ARCHIVE/'build.json').read_bytes())

    def test_complete_replay(self):
        self.assertEqual(integrated.verify(), dict(source_requalification=dict(
                                                      base_source_commit=self.build['source_commit'],
                                                      current_source_commit=json.loads(
                                                          trials.CURRENT_SOURCE_REQUALIFICATION.read_bytes())['current_source_commit'],
                                                      current_denial_source_commit=json.loads(
                                                          trials.CURRENT_SOURCE_REQUALIFICATION.read_bytes())['current_denial_source_commit'],
                                                      runtime_changed_paths=[
                                                          'crates/tdns-resolver/src/pool.rs',
                                                          'crates/tdnsd/src/main.rs',
                                                      ],
                                                      forwarding_tests=134, q046_shutdown_tests=1,
                                                      resolver_pool_tests=json.loads(
                                                          trials.CURRENT_SOURCE_REQUALIFICATION.read_bytes()
                                                      )['current_pool_regression']['test_result']['passed'],
                                                      full_process_matrix_replayed=True,
                                                      process_matrix_daemons=162,
                                                      process_matrix_manifest_sha256='a7cae5584cca0d6545f0956429b5527d211d9659334d589649fc3f76060e1b6c',
                                                      review_status='candidate full process-matrix requalification; independent review pending'),
                                                  authority_controls=94, signed_ecs_replies=512,
                                                  signed_ecs_snapshots=256, denial_publications=16,
                                                  forwarding_tests=134, supplemental_denial_daemons=4,
                                                  denial_refresh_daemons=2,
                                                  supplemental_denial_publications=16,
                                                  current_process_matrix_daemons=162,
                                                  pending_rrsig_differences=32))

    def test_release_source_exception_accepts_only_the_s01_test_insertion(self):
        record = json.loads(trials.CURRENT_SOURCE_REQUALIFICATION.read_bytes())
        q046 = json.loads((trials.ROOT / trials.Q046_INTEGRATED_PATH).read_bytes())
        before = record['current_source_commit']
        after = q046['source_commit']
        diff = subprocess.check_output(
            ['git', 'diff', '--no-ext-diff', '--no-color', '--unified=0',
             f'{before}..{after}', '--', source_policy.INLINE_TEST_SOURCE],
            cwd=trials.ROOT,
        )

        self.assertTrue(source_policy.known_inline_test_delta(diff))
        self.assertFalse(source_policy.same_runtime_source(trials.ROOT, before, after))
        self.assertTrue(source_policy.same_release_runtime_source(
            trials.ROOT, before, after))

        controls = (
            diff.replace(
                b'+    fn s01_admin_cli_default_is_private_ipv4_loopback() {',
                b'+    fn other_admin_cli_test() {',
                1,
            ),
            diff.replace(
                b'+        assert!(config.admin.admin_addr().ip().is_loopback());',
                b'+        assert!(config.admin.admin_addr().ip().is_loopback());\n'
                b'+        assert_eq!(config.admin.admin_addr().port(), 8053);',
                1,
            ),
            diff + b'@@ -100,0 +100,1 @@ production\n+fn production_change() {}\n',
        )
        for changed in controls:
            with self.subTest(diff=changed[-80:]):
                self.assertFalse(source_policy.known_inline_test_delta(changed))

    def test_current_process_matrix_rejects_build_provenance_mutations(self):
        matrix = integrated.current_matrix
        original_read = matrix.read

        cases = (
            ('signed-ecs/builds.json',
             lambda builds: builds[0].update(pool_sha256='0' * 64),
             matrix._check_signed_ecs, 'current signed ECS build provenance differs'),
            ('signed-ecs/builds.json',
             lambda builds: builds[0]['project_artifacts'].append(
                 copy.deepcopy(builds[0]['project_artifacts'][0])),
             matrix._check_signed_ecs, 'current signed ECS build provenance differs'),
            ('authority/build.json',
             lambda build: build['peer'].update(tree='0' * 40),
             matrix._check_authority,
             'current integrated authority build roles or validation peer differ'),
            ('authority/build.json',
             lambda build: build['daemon'].pop('build_log_sha256'),
             matrix._check_authority,
             'current integrated authority build log provenance differs'),
            ('authority/build.json',
             lambda build: build['daemon']['project_artifacts'].append(
                 copy.deepcopy(build['daemon']['project_artifacts'][0])),
             matrix._check_authority, 'current integrated authority project rebuild differs'),
        )
        for suffix, mutate, check, message in cases:
            def altered_read(path):
                value = original_read(path)
                if Path(path).as_posix().endswith(suffix):
                    mutate(value)
                return value

            with self.subTest(suffix=suffix, message=message), \
                    patch.object(matrix, 'read', side_effect=altered_read), \
                    self.assertRaisesRegex(ValueError, message):
                check(matrix.CAPTURE_COMMIT)

    def test_current_process_matrix_counts_the_pending_rrsig_differences(self):
        matrix = integrated.current_matrix
        reports = [dict(results=[f'Pending RRSIG difference {index}' for index in range(32)])
                   for _ in range(2)]
        self.assertEqual(matrix.pending_rrsig_differences(reports), 32)
        reports[1]['results'].pop()
        with self.assertRaisesRegex(
                ValueError, 'current integrated authority RRSIG difference observations differ'):
            matrix.pending_rrsig_differences(reports)

    def test_superseded_current_denial_pair_remains_archive_qualified(self):
        integrated.verify_archived_denial()

    def test_runtime_changes_reopen_the_whole_campaign(self):
        original = trials.runtime_changes

        def changed(root, before, after):
            return sorted((*original(root, before, after), 'crates/tdns-policy/src/lib.rs'))

        with patch.object(trials, 'runtime_changes', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'runtime changes exceed the requalified source inventory'):
                integrated.verify()

    def test_source_requalification_rejects_scope_and_result_mutations(self):
        record = json.loads(trials.CURRENT_SOURCE_REQUALIFICATION.read_bytes())
        mutations = (
            (lambda item: item.update(runtime_changed_paths=['crates/tdns-resolver/src/pool.rs']),
             'runtime changes exceed the requalified source inventory'),
            (lambda item: item['runtime_source_changes'][0].update(diff_sha256='0' * 64),
             'source delta changed'),
            (lambda item: item['runtime_source_changes'][0].update(path='crates/tdns-policy/src/lib.rs'),
             'runtime changes exceed the requalified source inventory'),
            (lambda item: item['current_forwarding_test_run']['test_result'].update(passed=133),
             'current-source forwarding test receipt differs from the release capture'),
            (lambda item: item['current_forwarding_test_run'].update(test_binary_sha256='0'*64),
             'current-source forwarding test receipt differs from the release capture'),
            (lambda item: item['current_pool_regression']['test_result'].update(failed=1),
             'current-source resolver pool receipt differs from the release capture'),
            (lambda item: item['q046_integrated_condition_capture'].update(path='../outside.json'),
             'Q046 integrated condition capture path differs'),
            (lambda item: item['q046_integrated_condition_capture'].update(sha256='0' * 64),
             'Q046 current-source shutdown evidence binding differs'),
            (lambda item: item.update(full_process_matrix_replayed=False),
             'integrated-forwarder requalification understates or overstates its scope'),
            (lambda item: item['process_matrix_capture'].update(sha256='0' * 64),
             'process matrix manifest digest differs'),
        )
        for mutate, message in mutations:
            with self.subTest(message=message):
                changed = copy.deepcopy(record)
                mutate(changed)
                with self.assertRaisesRegex(ValueError, message):
                    trials.validate_current_source_requalification(self.build, changed)

    def test_archived_base_runtime_denial_pair_remains_qualifiable(self):
        record = json.loads(trials.CURRENT_SOURCE_REQUALIFICATION.read_bytes())
        record['current_denial_source_commit'] = 'dff63aee4ff08dce90c99f4a14c3b6b12a508130'
        result = trials.validate_current_source_requalification(self.build, record)
        self.assertEqual(result['current_denial_source_commit'], record['current_denial_source_commit'])

    def test_archive_cannot_qualify_the_current_daemon(self):
        old = copy.deepcopy(self.build)
        old.update(source_commit=self.previous['source_commit'], runtime_source=self.previous['runtime_source'])
        with self.assertRaisesRegex(ValueError, 'source requalification revision differs'):
            trials.validate_current_source_requalification(old)

    def test_denial_pair_requires_its_own_capture_revision(self):
        changed = dict(self.build, denial_capture_commit='0' * 40)
        with self.assertRaisesRegex(ValueError, 'historical denial source differs from its capture build'):
            integrated.check_denials(changed, set())

    def test_denial_refresh_requires_its_recorded_source_and_snapshot(self):
        build = dict(self.build, _source_requalification=
                     trials.validate_current_source_requalification(self.build))
        current = integrated.CURRENT_DENIAL / 'comparison.json'
        original_read = Path.read_bytes

        def altered(path):
            if path == current:
                value = json.loads(original_read(path))
                value['source_commit'] = self.build['denial_capture_commit']
                return json.dumps(value).encode()
            return original_read(path)

        with patch.object(Path, 'read_bytes', altered), \
                patch.object(integrated.denial, 'verify_export'), \
                patch.object(integrated, 'verify_group'), \
                self.assertRaisesRegex(ValueError, 'denial refresh source differs'):
            integrated.check_denials(build, set())

        original_read = Path.read_bytes

        def missing_snapshot(path):
            if path == integrated.CURRENT_DENIAL / 'candidate-a.json':
                value = json.loads(original_read(path))
                value['provenance']['runtime_source'] = None
                return json.dumps(value).encode()
            return original_read(path)

        with patch.object(Path, 'read_bytes', missing_snapshot), \
                patch.object(integrated.denial, 'verify_export'), \
                patch.object(integrated, 'verify_group'), \
                self.assertRaisesRegex(ValueError, 'runtime source snapshot missing or unsupported'):
            integrated.check_denials(build, set())

    def test_build_rejections(self):
        for change, message in (
                (lambda r: r.pop('denial_capture_commit'), 'outside the candidate history'),
                (lambda r: r.update(denial_capture_commit=self.previous['source_commit']), 'runtime source'),
                (lambda r: r.update(runtime_source=None), 'snapshot missing'),
                (lambda r: r['inputs_sha256'].pop('Cargo.lock'), 'fixture set'),
                (lambda r: r['inputs_sha256'].pop('tools/reference/replay_native_ecs_zero_denial.py'),
                 'denial collector missing'),
                (lambda r: r['inputs_sha256'].update({'tools/reference/replay_native_ecs_zero_denial.py': '0'*64}),
                 'input changed'),
                (lambda r: r['inputs_sha256'].pop(trials.EDNS_SOURCE), 'EDNS test source'),
                (lambda r: r['inputs_sha256'].update({'tools/resolver-spike/Cargo.lock': '0'*64}), 'input changed'),
                (lambda r: r['peer'].update(tree='0'*40), 'validation peer changed'),
                (lambda r: r['peer'].update(artifacts=[]), 'peer project rebuild'),
                (lambda r: r.update(schema=1), 'build or approval'),
                (lambda r: r['peer']['project_artifacts'].pop(), 'peer project rebuild'),
                (lambda r: r['peer']['project_artifacts'][0].update(fresh=True), 'peer project rebuild'),
                (lambda r: r['peer']['project_artifacts'][0].update(fresh=0), 'peer project rebuild'),
                (lambda r: r['peer']['project_artifacts'][0].update(manifest='Cargo.toml'), 'peer project rebuild'),
                (lambda r: r['inputs_sha256'].update({trials.TEST_SOURCE: '0' * 64}), 'input changed'),
                (lambda r: r['stock']['project_artifacts'][0].update(fresh=True), 'rebuild differs'),
                (lambda r: r['matrix'].update(observer=r['matrix']['stock']), 'role separation'),
                (lambda r: r['matrix_observer_build'].update(binary_sha256='0'*64), 'role separation'),
                (lambda r: r['matrix_observer_build']['project_artifacts'].pop(), 'rebuild differs'),
                (lambda r: r['signed'].update(pool_sha256='0'*64), 'stock pool source'),
                (lambda r: r['forwarding_tests']['passed'].pop(), 'test coverage'),
                (lambda r: r['forwarding_tests']['compiled'].pop(), 'test coverage'),
                (lambda r: r['forwarding_tests']['compiled'].append('uncaptured_test'), 'test coverage')):
            with self.subTest(message=message):
                altered = copy.deepcopy(self.build)
                change(altered)
                with self.assertRaisesRegex(ValueError, message):
                    trials.validate_build(altered, self.previous)

    def test_equal_test_lists_still_require_the_original_regressions(self):
        altered = copy.deepcopy(self.build)
        baseline = json.loads((trials.BASELINE_FOLDER/'build.json').read_bytes())
        name = baseline['forwarding_tests']['passed'][0]
        for field in ('compiled', 'passed'):
            altered['forwarding_tests'][field].remove(name)
        with self.assertRaisesRegex(ValueError, 'test coverage'):
            trials.validate_build(altered, self.previous)

    def test_build_requires_transitive_test_sources_and_fixtures(self):
        for path in (
                'crates/tdnsd/tests/support/udp_observation.rs',
                'crates/tdnsd/tests/forwarding_config/doh_signal.py',
                'crates/tdnsd/tests/forwarding_config/doh_lifecycle.rs',
                'evidence/s05/resolver-doh-forwarding-reference.json'):
            altered = copy.deepcopy(self.build)
            del altered['inputs_sha256'][path]
            with self.subTest(path=path), self.assertRaisesRegex(
                    ValueError, 'transitive test source or include input missing|fixture set'):
                trials.validate_build(altered, self.previous)

    def test_verifier_updates_preserve_producer_binding_and_workload_guards(self):
        original = Path.read_bytes
        for path, allowed in (('tools/reference/runtime_source.py', True),
                              ('tools/perf/forwarder_trials.py', False)):
            def changed(file):
                return b'changed tool' if file == trials.ROOT / path else original(file)

            with self.subTest(path=path), patch.object(Path, 'read_bytes', changed):
                if allowed:
                    trials.validate_build(self.build, self.previous)
                else:
                    with self.assertRaisesRegex(ValueError, 'trial input changed'):
                        trials.validate_build(self.build, self.previous)
        altered = copy.deepcopy(self.build)
        altered['inputs_sha256']['tools/reference/runtime_source.py'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'trial input changed'):
            trials.validate_build(altered, self.previous)

    def test_equal_test_lists_cannot_drop_adaptive_edns_or_archived_cases(self):
        for name in (trials.ADAPTIVE_TEST, *trials.EDNS_TESTS, self.previous['sharing']['passed'][0]):
            altered = copy.deepcopy(self.build)
            for field in ('compiled', 'passed'):
                altered['forwarding_tests'][field].remove(name)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'test coverage'):
                trials.validate_build(altered, self.previous)

    def test_integrated_authority_rejections(self):
        expected = json.loads((trials.S05/'cache-state/integrated-a.json').read_bytes())
        for change, message in (
                (lambda r: r.update(daemon_sha256=self.build['stock']['binary_sha256']), 'build binding'),
                (lambda r: r.update(peer_sha256='0'*64), 'build binding'),
                (lambda r: r.update(local_authority_controls=46), 'authority control'),
                (lambda r: r['fixtures_sha256'].clear(), 'fixture set'),
                (lambda r: r['results'].__setitem__(-1, 'bad_denial incorrect'), 'client replies')):
            with self.subTest(message=message):
                altered = integrated.read('integrated-a.json')
                change(altered)
                with self.assertRaisesRegex(ValueError, message):
                    integrated.check_authority(altered, self.build, expected)

    def test_process_ids_are_unique_across_suites(self):
        for pid in (True, 0, 7):
            with self.subTest(pid=pid), self.assertRaisesRegex(ValueError, 'identity reused'):
                integrated.check_processes({7}, [pid])

    def test_matrix_requires_the_measured_binary_and_actual_peer_queries(self):
        wrong_source = copy.deepcopy(self.build)
        wrong_source['matrix_observer_build']['pool_sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'observer source'):
            integrated.check_matrix(wrong_source, set())
        read = integrated.read
        for change in (lambda r: r['observer'].update(daemon_sha256='0'*64),
                       lambda r: r['stock']['trials'][0]['queries'].pop(),
                       lambda r: r['observer']['trials'][0]['cache'].pop(),
                       lambda r: r.update(runtime_source=None)):
            def altered(name):
                record = read(name)
                change(record)
                return record

            with patch.object(integrated, 'read', side_effect=altered), self.assertRaises(ValueError):
                integrated.check_matrix(self.build, set())
