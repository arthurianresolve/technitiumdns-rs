"""Reject inferred attachment, lost caller deadlines and substituted executions."""

import copy
import json
import unittest
from unittest.mock import patch

import runtime_source

import verify_native_waiter_lifecycle as evidence


class NativeWaiterLifecycleControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((evidence.FOLDER / 'report.json').read_bytes())

    def test_observer_supplies_the_synthetic_flight_sender_only_once(self):
        case = evidence.case
        original = (case.ROOT / case.TESTS).read_bytes()
        observed = case.overlay_tests(original, b'probe')
        sender = b'\n            lifecycle_sender: _sender,'
        self.assertEqual(observed.count(sender), 1)
        self.assertEqual(observed.replace(sender, b''), original + b'\nprobe')
        with self.assertRaisesRegex(ValueError, 'observer anchor changed'):
            case.overlay_tests(original.replace(b'task: task.abort_handle(),', b'task,'), b'probe')

    def row(self, mode='capacity-2'):
        return copy.deepcopy(next(row for row in self.record['results'] if row['mode'] == mode))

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

    def test_complete_source_bound_matrix(self):
        self.assertEqual(evidence.validate(self.record, require_current=False), 26)
        self.assertEqual(sum(len(row['observations']) for row in self.record['results']), 2128)

    def test_pinned_current_matrix_can_be_replayed_without_current_source_credit(self):
        self.assertEqual(evidence.verify(require_current=False), 26)

    def test_current_matrix_has_distinct_processes_and_no_archive_credit(self):
        processes = {row['process']['pid'] for row in self.record['results']}
        for folder, digest in evidence.ADDITIONAL_CURRENT.items():
            repeated = json.loads((folder / 'report.json').read_bytes())
            self.assertNotEqual(repeated['build']['source_commit'], self.record['build']['source_commit'])
            self.assertEqual(evidence.verify_current(folder, digest), 26)
            repeated_processes = {row['process']['pid'] for row in repeated['results']}
            self.assertEqual(len(repeated_processes), 26)
            self.assertFalse(processes.intersection(repeated_processes))
            processes.update(repeated_processes)
        self.assertEqual(len(processes), 26 + 26 * len(evidence.ADDITIONAL_CURRENT))

    def test_default_verifier_checks_the_primary_current_matrix_digest(self):
        with patch.object(evidence, 'GROUP_SHA', '0' * 64):
            with self.assertRaisesRegex(ValueError, 'native waiter lifecycle changed'):
                evidence.verify()

    def test_current_matrix_cannot_use_archive_scope_to_hide_runtime_changes(self):
        with patch.object(runtime_source, 'same_runtime_source', return_value=False):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
                evidence.verify()

    def test_historical_evidence_does_not_grant_current_runtime_credit(self):
        for folder in evidence.ARCHIVES:
            archived = json.loads((folder / 'report.json').read_bytes())
            self.assertEqual(evidence.verify_archive(folder), 26)
            with self.subTest(folder=folder), self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
                evidence.validate(archived)
        archived['build']['runtime_source']['objects']['crates'] = '0' * 40
        with self.assertRaisesRegex(ValueError, 'runtime source snapshot differs from its commit'):
            evidence.validate(archived, require_current=False)

    def test_client_limit_is_bound_to_the_recorded_revision(self):
        for commit, limit, other in (('c1ee97d7', 2500, 10_000), ('09b11c12', 10_000, 2500)):
            with self.subTest(commit=commit):
                self.assertEqual(evidence.client_limit_ms(commit), limit)
                row = self.row('deadlines')
                for snapshot in row['observations']:
                    snapshot['limits']['client_ms'] = limit
                evidence.validate_rows(row, client_ms=limit)
                with self.assertRaisesRegex(ValueError, 'deadline or retained state differs'):
                    evidence.validate_rows(row, client_ms=other)

    def test_limit_counts_require_integers_and_complete_fields(self):
        for field, altered in (('queue', False), ('workers', True), ('queue', None)):
            row = self.row(); row['observations'][0]['limits'][field] = altered
            with self.subTest(field=field, altered=altered), self.assertRaises(ValueError):
                evidence.validate_rows(row)
        row = self.row(); row['observations'][0]['limits'].pop('queue')
        with self.assertRaises(ValueError):
            evidence.validate_rows(row)

    def test_namespace_witness_requires_a_boolean(self):
        record = copy.deepcopy(self.record); record['results'][0]['process']['isolated_loopback'] = 1
        with self.assertRaisesRegex(ValueError, 'native waiter execution identity differs'):
            evidence.validate(record, require_current=False)

    def test_each_attachment_needs_its_actual_receiver(self):
        row = self.row(); row['observations'][1]['receivers'] -= 1
        with self.assertRaises(ValueError):
            evidence.validate_rows(row)

    def test_no_lifecycle_phase_can_be_omitted(self):
        row = self.row(); row['observations'].pop(2)
        with self.assertRaises(ValueError):
            evidence.validate_rows(row)

    def test_cancelled_caller_cannot_keep_its_permit(self):
        row = self.row()
        next(o for o in row['observations'] if o['phase'] == 'cancel')['waiters'] += 1
        with self.assertRaises(ValueError):
            evidence.validate_rows(row)

    def test_cancelling_all_callers_must_preserve_worker_and_sole_flight_receiver(self):
        for field, value in (('workers', 0), ('flights', 0), ('receivers', 0), ('task_finished', True)):
            row = self.row()
            [o for o in row['observations'] if o['phase'] == 'cancel-all'][-1][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.validate_rows(row)

    def test_held_work_cannot_publish_early(self):
        row = self.row(); row['observations'][0].update(entries=1, charges=[100], bytes=100)
        with self.assertRaises(ValueError):
            evidence.validate_rows(row)

    def test_caller_deadline_cannot_expire_the_surviving_waiter(self):
        row = self.row('deadlines')
        next(o for o in row['observations'] if o['phase'] == 'short-expired').update(waiters=0, receivers=1)
        with self.assertRaises(ValueError):
            evidence.validate_rows(row)

    def test_warm_cache_cannot_churn_its_reservation(self):
        row = self.row('deadlines'); row['observations'][-1]['bytes'] += 1
        row['observations'][-1]['charges'][0] += 1
        with self.assertRaises(ValueError):
            evidence.validate_rows(row)

    def test_measured_zero_cannot_be_missing_or_boolean(self):
        for value in (None, False):
            row = self.row(); row['observations'][0]['entries'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                evidence.validate_rows(row)

    def test_source_and_overlay_bindings_are_not_optional(self):
        for change in (lambda r: r['build']['source_sha256'].pop(evidence.case.PROBE),
                       lambda r: r['build']['variants']['observer'].update(pool_source_sha256='0' * 64)):
            record = copy.deepcopy(self.record); change(record)
            with self.assertRaises(ValueError):
                evidence.validate(record, require_current=False)

    def test_processes_and_profiles_cannot_be_reused_or_dropped(self):
        for change in (lambda r: r['results'].pop(),
                       lambda r: r['results'][1]['process'].update(pid=r['results'][0]['process']['pid'])):
            record = copy.deepcopy(self.record); change(record)
            with self.assertRaises(ValueError):
                evidence.validate(record, require_current=False)

    def test_zero_tests_or_stock_substitution_cannot_pass(self):
        for change in (lambda r: r['results'][0].update(tests_passed=0),
                       lambda r: r['build']['variants']['observer'].update(
                           binary_sha256=r['build']['variants']['stock']['binary_sha256'])):
            record = copy.deepcopy(self.record); change(record)
            with self.assertRaises(ValueError):
                evidence.validate(record, require_current=False)


if __name__ == '__main__':
    unittest.main()
