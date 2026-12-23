"""Reject socket-only attachment claims and unsupported original counter states."""

import copy
import json
import unittest

import verify_original_waiter_lifecycle as evidence


class OriginalWaiterLifecycleControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((evidence.FOLDER / 'report.json').read_bytes())

    def row(self):
        return copy.deepcopy(next(r for r in self.record['results'] if r['role'] == 'observer' and r['callers'] == 513))

    def test_complete_source_bound_matrix_and_independent_common_controls(self):
        self.assertEqual(evidence.verify(), 14)
        self.assertEqual(sum(r['callers'] for r in self.record['results'] if r['role'] == 'observer'), 2070)
        self.assertEqual(sum(r['observation']['common_parent_equal'] is True for r in self.record['results']), 4)

    def test_unanswered_sockets_cannot_replace_actual_pending_continuations(self):
        for value in (None, {}, dict(task_status='WaitingForActivation', continuation_shape='list',
                                   active_when_any=512, each_first_task_is_root=True, each_delay_is_pending=True)):
            row = self.row(); row['observation']['held']['observed_waiters'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                evidence.validate_observation(row)

    def test_each_promise_must_reference_the_actual_root_and_a_pending_delay(self):
        for field in ('each_first_task_is_root', 'each_delay_is_pending'):
            row = self.row(); row['observation']['held']['observed_waiters'][field] = False
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.validate_observation(row)

    def test_live_root_and_collection_shape_are_required(self):
        for field, value in (('task_status', 'RanToCompletion'), ('continuation_shape', 'single')):
            row = self.row(); row['observation']['held']['observed_waiters'][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.validate_observation(row)

    def test_extra_peer_work_or_incomplete_cleanup_is_visible(self):
        for field in ('late_peer_datagrams', 'tasks_after', 'queue_after', 'cache_entries'):
            row = self.row(); row['observation']['post'][field] += 1
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.validate_observation(row)

    def test_client_input_and_reply_lifetime_cannot_be_substituted(self):
        for field, value in (('query_sha256', '0' * 64), ('ttl', 1), ('id', 1), ('address', '192.0.2.74')):
            row = self.row(); row['observation']['client'][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.validate_observation(row)

    def test_measured_zero_cannot_be_boolean_or_missing(self):
        for value in (False, None):
            row = self.row(); row['observation']['post']['queue_after'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                evidence.validate_observation(row)

    def test_runtime_observer_calibration_and_own_binary_must_match(self):
        for change in (lambda r: r['header']['waiter_calibration'].update(unknown_rejected=False),
                       lambda r: r['header'].update(runner_sha256='0' * 64),
                       lambda r: r['header']['waiter_calibration'].update(zero=False)):
            record = copy.deepcopy(self.record); change(record['results'][2])
            with self.assertRaises(ValueError):
                evidence.validate(record)

    def test_original_common_profile_and_source_identity_cannot_be_dropped(self):
        for change in (lambda r: r['results'].pop(0),
                       lambda r: r['build']['source_sha256'].pop(evidence.case.PROBE),
                       lambda r: r['results'][0]['observation'].update(common_parent_equal=False)):
            record = copy.deepcopy(self.record); change(record)
            with self.assertRaises(ValueError):
                evidence.validate(record)

    def test_processes_cannot_be_reused(self):
        record = copy.deepcopy(self.record)
        record['results'][1]['process'] = record['results'][0]['process']
        with self.assertRaises(ValueError):
            evidence.validate(record)


if __name__ == '__main__':
    unittest.main()
