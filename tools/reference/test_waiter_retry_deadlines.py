"""Reject hidden retries, endpoint substitution and expired caller budgets."""

import copy
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import capture_waiter_retry_deadlines as capture
import runtime_source

import verify_waiter_retry_deadlines as evidence


class RetryCollectorTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.work / 'build-record.json').write_text(json.dumps(dict(source_commit='test', source_sha256={}, runtime_source={})))
        self.enterContext(patch.object(capture.os, 'sched_getaffinity', return_value={2, 4}))
        self.enterContext(patch.object(capture.case, 'source', return_value={}))
        self.enterContext(patch.object(capture, 'check_binaries'))
        self.runtime = self.enterContext(patch.object(capture, 'validate_runtime_source'))
        self.profiles = [(role, 'common', 'control', ['udp', 'udp'], repeat)
                         for role in ('original', 'stock') for repeat in ('a', 'b')]
        self.enterContext(patch.object(capture.case, 'profiles', return_value=self.profiles))
        self.run_trial = self.enterContext(patch.object(capture, 'run_trial'))
        for method in ('normalize_original', 'normalize_native', 'comparison', 'validate_observation', 'validate'):
            self.enterContext(patch.object(evidence, method, return_value={}))

    def test_isolated_slots_and_original_first_checkpoint_keep_schedule_order(self):
        barrier = threading.Barrier(2)
        cpus = set()

        def run(command, *, log, **kwargs):
            if log.name.startswith('stock-'):
                originals = json.loads((self.work / 'original-results.json').read_bytes())
                self.assertEqual([r['repeat'] for r in originals], ['a', 'b'])
            else:
                self.assertFalse((self.work / 'original-results.json').exists())
                cpus.add(command[2])
            barrier.wait(timeout=3)
            log.touch()

        self.run_trial.side_effect = run
        capture.collect(self.work, workers=2)
        self.assertEqual(cpus, {'2', '4'})
        rows = json.loads((self.work / 'report.json').read_bytes())['results']
        self.assertEqual([(r['role'], r['repeat']) for r in rows], [(p[0], p[-1]) for p in self.profiles])

    def test_failed_original_never_starts_candidates_or_publishes_success(self):
        self.run_trial.side_effect = RuntimeError('trial failed')
        with self.assertRaisesRegex(RuntimeError, 'trial failed'):
            capture.collect(self.work, workers=2)
        self.assertTrue(all(call.kwargs['log'].name.startswith('original-') for call in self.run_trial.call_args_list))
        self.assertFalse((self.work / 'original-results.json').exists())
        self.assertFalse((self.work / 'report.json').exists())

    def test_stale_candidate_output_rejected_before_first_original(self):
        path = self.work / (capture.trial_name(self.profiles[-1]) + '.log')
        path.write_text('retained')
        with self.assertRaisesRegex(ValueError, 'already exists'):
            capture.collect(self.work)
        self.run_trial.assert_not_called()
        self.assertEqual(path.read_text(), 'retained')

    def test_stale_runtime_rejected_before_first_original(self):
        self.runtime.side_effect = ValueError('runtime changed')
        with self.assertRaisesRegex(ValueError, 'runtime changed'):
            capture.collect(self.work)
        self.runtime.assert_called_once_with({}, capture.ROOT, 'test')
        self.run_trial.assert_not_called()

    def test_candidate_failure_keeps_originals_without_a_completed_report(self):
        def run(command, *, log, **kwargs):
            if log.name.startswith('stock-'):
                raise RuntimeError('candidate failed')
            log.touch()

        self.run_trial.side_effect = run
        with self.assertRaisesRegex(RuntimeError, 'candidate failed'):
            capture.collect(self.work)
        self.assertEqual(len(json.loads((self.work / 'original-results.json').read_bytes())), 2)
        self.assertFalse((self.work / 'report.json').exists())

    def test_worker_limit_respects_affinity_before_launch(self):
        for count in (True, 0, 3, 9):
            with self.subTest(workers=count), self.assertRaisesRegex(ValueError, 'available CPUs'):
                capture.collect(self.work, workers=count)
        self.run_trial.assert_not_called()


class WaiterRetryDeadlineControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((evidence.FOLDER / 'report.json').read_bytes())

    def row(self, role='observer', order='edns-before-plain'):
        return copy.deepcopy(next(r for r in self.report['results'] if r['role'] == role and
                                  r['mode'] == 'deadline' and r['order'] == order and r['transports'] == ['tcp', 'tcp']))

    def test_packet_expectations_are_scoped_to_one_report(self):
        previous = evidence.previous
        with patch.object(previous, 'query_sha', wraps=previous.query_sha) as digest:
            self.assertEqual(evidence.validate(self.report, require_current=False), 56)
            self.assertEqual(digest.call_count, 4)
        with patch.object(previous, 'query_sha', return_value='0' * 64):
            with self.assertRaisesRegex(ValueError, 'deadline response'):
                evidence.validate(self.report, require_current=False)

    def test_second_caller_uses_first_send_clock_and_rechecks_early_wakeups(self):
        elapsed = iter([103, 999, 1000])
        with patch.object(capture.time, 'sleep') as sleep:
            capture.wait_for_second_caller(lambda: next(elapsed), 1000)
        self.assertEqual([call.args for call in sleep.call_args_list], [(0.897,), (0.001,)])

    def test_slow_peer_does_not_add_delay_or_hide_late_send(self):
        with patch.object(capture.time, 'sleep') as sleep:
            capture.wait_for_second_caller(lambda: 1101, 1000)
        sleep.assert_not_called()
        value = self.row()['observation']
        value['held']['clocks']['second_sent_ms'] = 1101
        with self.assertRaisesRegex(ValueError, 'independent caller window'):
            evidence.validate_retry(value, 'edns-before-plain', True)

    def test_default_verification_still_requires_the_current_runtime(self):
        actual = runtime_source.runtime_objects
        def changed(root, commit):
            snapshot = actual(root, commit)
            if commit == 'HEAD':
                snapshot = {**snapshot, 'crates': '0' * 40}
            return snapshot
        with patch.object(runtime_source, 'runtime_objects', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
                evidence.verify()

    def test_complete_source_bound_default_worker_matrix(self):
        self.assertEqual(evidence.validate(self.report, require_current=False), 56)
        self.assertEqual(self.report['comparison']['paired_replies'], 56)
        self.assertEqual(self.report['comparison']['differences'], dict(flags=0, rcode=0, address=0, errors=0))

    def test_historical_matrix_does_not_grant_current_runtime_credit(self):
        for folder in evidence.ARCHIVES:
            archived = json.loads((folder / 'report.json').read_bytes())
            self.assertEqual(evidence.verify_archive(folder), 56)
            # The serial and parallel captures can have identical runtime trees.
            # Exercise the stale gate independently of which checkout runs this test.
            actual = runtime_source.runtime_objects
            def changed(root, commit):
                objects = actual(root, commit)
                return {**objects, 'crates': '0' * 40} if commit == 'HEAD' else objects
            with self.subTest(folder=folder), patch.object(runtime_source, 'runtime_objects', side_effect=changed):
                with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
                    evidence.validate(archived)
        archived['build']['runtime_source']['objects']['crates'] = '0' * 40
        with self.assertRaisesRegex(ValueError, 'runtime source snapshot differs from its commit'):
            evidence.validate(archived, require_current=False)

    def test_native_parent_reference_is_a_pinned_repository_artifact(self):
        parent = self.report['build']['native_parent']
        for changed in ({**parent, 'path': '/tmp/report.json'}, {**parent, 'sha256': '0' * 64},
                        {**parent, 'path': '../outside/report.json'}):
            with self.subTest(reference=changed), self.assertRaises(ValueError):
                evidence.case.native_parent_reference(changed)
        report = copy.deepcopy(self.report)
        report['build']['source_sha256'][parent['path']] = '0' * 64
        with self.assertRaises(ValueError):
            evidence.validate(report, require_current=False)

    def test_first_edns_and_plain_retry_are_both_required(self):
        for change in (lambda v: v['peer']['requests'].pop(),
                       lambda v: v['peer']['requests'].reverse()):
            value = self.row()['observation']; change(value)
            with self.assertRaises(ValueError): evidence.validate_retry(value, 'edns-before-plain', True)

    def test_retry_must_arrive_before_first_caller_timeout(self):
        value = self.row()['observation']
        value['peer']['requests'][1]['elapsed_ms'] = value['held']['clocks']['first_reply_ms'] + 1
        with self.assertRaisesRegex(ValueError, 'retry did not occur before first caller timeout'):
            evidence.validate_retry(value, 'edns-before-plain', True)

    def test_plain_reply_uses_the_actual_retry_endpoint(self):
        value = self.row()['observation']
        value['peer']['responses'][1]['endpoint'] = value['peer']['requests'][0]['endpoint']
        with self.assertRaisesRegex(ValueError, 'response correlation'):
            evidence.validate_retry(value, 'edns-before-plain', True)

    def test_wire_identity_cannot_be_substituted(self):
        for field in ('id', 'query_sha256'):
            value = self.row()['observation']
            value['peer']['requests'][1][field] = -1 if field == 'id' else '0' * 64
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.validate_retry(value, 'edns-before-plain', True)

    def test_plain_and_late_reply_order_is_not_inferred(self):
        value = self.row()['observation']; value['peer']['responses'].reverse()
        with self.assertRaisesRegex(ValueError, 'response order changed'):
            evidence.validate_retry(value, 'edns-before-plain', True)

    def test_peer_cannot_release_before_the_actual_first_timeout(self):
        value = self.row()['observation']
        value['peer']['responses'][0]['elapsed_ms'] = value['held']['clocks']['first_reply_ms'] - 1
        with self.assertRaisesRegex(ValueError, 'release or late observation window'):
            evidence.validate_retry(value, 'edns-before-plain', True)

    def test_late_reply_observation_window_must_complete(self):
        value = self.row()['observation']
        value['held']['after_late_observed_ms'] = value['peer']['responses'][0]['elapsed_ms'] + 1
        with self.assertRaisesRegex(ValueError, 'release or late observation window'):
            evidence.validate_retry(value, 'edns-before-plain', True)

    def test_after_plain_variant_requires_survivor_completion_first(self):
        value = self.row(order='edns-after-plain')['observation']
        value['peer']['responses'][1]['elapsed_ms'] = value['held']['clocks']['second_reply_ms'] - 1
        with self.assertRaisesRegex(ValueError, 'before plain completion'):
            evidence.validate_retry(value, 'edns-after-plain', True)

    def test_a_survivor_does_not_get_a_restarted_deadline(self):
        value = self.row()['observation']
        clock = value['held']['clocks']; clock['second_reply_ms'] = clock['second_sent_ms'] + evidence.case.spec()['caller_ms'] + 1
        with self.assertRaisesRegex(ValueError, 'independent caller window'):
            evidence.validate_retry(value, 'edns-before-plain', True)

    def test_late_answer_cannot_replace_the_plain_answer(self):
        row = self.row(); row['observation']['replies'][-1]['address'] = evidence.case.spec()['late_answer']
        with self.assertRaises(ValueError): evidence.validate_observation(row, self.report['build'])

    def test_default_worker_and_retry_schedule_are_not_overridden(self):
        self.assertNotIn('worker_ms', evidence.case.native_config()['limits'])
        self.assertEqual(self.report['schema'], 2)
        self.assertEqual(self.row()['observation']['native_states'][0]['worker_ms'], 12_000)
        value = self.row()['observation']
        value['peer']['requests'][1]['elapsed_ms'] = 1875
        with self.assertRaisesRegex(ValueError, 'retry did not occur'):
            evidence.validate_retry(value, 'edns-before-plain', True)

    def test_default_worker_rejects_a_different_budget(self):
        row = self.row(); row['observation']['native_states'][0]['worker_ms'] = 6000
        with self.assertRaises(ValueError): evidence.validate_observation(row, self.report['build'])

    def test_warm_object_selection_and_accounting_are_actual(self):
        for field, altered in (('selected_entries', 0), ('bytes', 0), ('cached', False)):
            row = self.row(); row['observation']['native_states'][-1][field] = altered
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.validate_observation(row, self.report['build'])

    def test_original_late_reply_does_not_change_pending_cache_state(self):
        for field, altered in (('after_late_cache_entries', 1), ('after_late_root_completed', True)):
            value = self.row('original')['observation']; value['held'][field] = altered
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'original late reply changed cache'):
                evidence.validate_retry(value, 'edns-before-plain', False)

    def test_missing_and_boolean_measurements_are_rejected(self):
        for altered in (None, float('nan'), False):
            value = self.row()['observation']; value['peer']['requests'][1]['elapsed_ms'] = altered
            with self.subTest(altered=altered), self.assertRaises(ValueError):
                evidence.validate_retry(value, 'edns-before-plain', True)

    def test_cleanup_false_is_not_an_observed_zero(self):
        for role, field in (('original', 'tasks_after'), ('stock', 'exit_code')):
            row = self.row(role); row['observation']['cleanup'][field] = False
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, 'cleanup differs'):
                evidence.validate_observation(row, self.report['build'])

    def test_comparison_keeps_both_response_orders_distinct(self):
        rows = copy.deepcopy(self.report['results'])
        original = next(r for r in rows if r['role'] == 'original' and r['mode'] == 'deadline' and r['order'] == 'edns-before-plain')
        original['observation']['replies'][1]['address'] = evidence.case.spec()['late_answer']
        compared = evidence.comparison(rows)
        self.assertEqual(compared['paired_replies'], 56)
        self.assertEqual(compared['differences'], dict(flags=0, rcode=0, address=1, errors=0))

    def test_native_parent_binary_and_producer_manifest_are_bound(self):
        for change in (lambda r: r['build']['stock'].update(binary_sha256='0' * 64),
                       lambda r: r['build']['source_sha256'].pop(evidence.case.BODY)):
            report = copy.deepcopy(self.report); change(report)
            with self.assertRaises(ValueError): evidence.validate(report, require_current=False)

    def test_missing_profiles_reused_processes_and_fabricated_approval_fail(self):
        for change in (lambda r: r['results'].pop(),
                       lambda r: r['results'][1]['observation'].update(pid=r['results'][0]['observation']['pid']),
                       lambda r: r['comparison'].update(approval='approved')):
            report = copy.deepcopy(self.report); change(report)
            with self.assertRaises(ValueError): evidence.validate(report, require_current=False)


if __name__ == '__main__':
    unittest.main()
