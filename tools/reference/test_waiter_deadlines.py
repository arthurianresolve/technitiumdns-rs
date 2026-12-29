"""Reject restarted deadlines, lost shared work and declared-only transport claims."""

import copy
import json
import unittest
from unittest.mock import patch

import runtime_source

import verify_waiter_deadlines as evidence


class WaiterDeadlineControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((evidence.FOLDER / 'report.json').read_bytes())

    def observation(self, role='observer'):
        return copy.deepcopy(next(r['observation'] for r in self.report['results']
                                  if r['role'] == role and r['mode'] == 'deadline' and r['transports'] == ['tcp', 'tcp']))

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
        self.assertEqual(evidence.validate(self.report, require_current=False), 32)
        self.assertEqual(self.report['comparison']['paired_replies'], 32)
        self.assertEqual(self.report['comparison']['differences'], dict(flags=0, rcode=0, address=0, errors=0))

    def test_stock_rebuild_evidence_cannot_be_removed_or_reused(self):
        for change in (lambda stock: stock.pop('recipe_source_sha256'),
                       lambda stock: stock['project_artifacts'][0].update(fresh=True),
                       lambda stock: stock.update(binary_sha256=self.report['build']['observer']['binary_sha256'])):
            report = copy.deepcopy(self.report); change(report['build']['stock'])
            with self.assertRaises(ValueError):
                evidence.validate(report, require_current=False)

    def test_historical_evidence_does_not_grant_current_runtime_credit(self):
        for folder in evidence.ARCHIVES:
            archived = json.loads((folder / 'report.json').read_bytes())
            self.assertEqual(evidence.verify_archive(folder), 32)
            with self.subTest(folder=folder), self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
                evidence.validate(archived)
        archived['build']['runtime_source']['objects']['crates'] = '0' * 40
        with self.assertRaisesRegex(ValueError, 'runtime source snapshot differs from its commit'):
            evidence.validate(archived, require_current=False)

    def test_current_observer_cannot_substitute_a_historical_stock_daemon(self):
        report = copy.deepcopy(self.report)
        archived = json.loads((evidence.ARCHIVE_FOLDER / 'report.json').read_bytes())
        report['build']['stock'] = archived['build']['stock']
        with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
            evidence.validate(report)

    def test_cleanup_counts_cannot_use_booleans_as_measured_zeroes(self):
        for role, field, altered in (('original', 'tasks_after', False), ('stock', 'exit_code', False),
                                     ('stock', 'no_late_work', 1)):
            report = copy.deepcopy(self.report)
            row = next(r for r in report['results'] if r['role'] == role)
            row['observation']['cleanup'][field] = altered
            with self.subTest(role=role, field=field), self.assertRaisesRegex(ValueError, 'cleanup differs'):
                evidence.validate(report, require_current=False)

    def test_peer_must_remain_held_until_first_timeout_is_observed(self):
        value = self.observation(); value['held']['clocks']['release_ms'] = value['held']['clocks']['first_reply_ms'] - 1
        with self.assertRaises(ValueError):
            evidence.validate_clock(value['held']['clocks'])

    def test_first_caller_cannot_timeout_early(self):
        value = self.observation(); value['held']['clocks']['first_reply_ms'] = 999
        with self.assertRaises(ValueError):
            evidence.validate_clock(value['held']['clocks'])

    def test_survivor_deadline_cannot_restart_when_first_caller_expires(self):
        value = self.observation(); clock = value['held']['clocks']; clock['second_reply_ms'] = clock['second_sent_ms'] + 2001
        with self.assertRaises(ValueError):
            evidence.validate_clock(clock)

    def test_declared_tcp_requires_an_actual_stream_socket(self):
        value = self.observation(); value['held']['clients'][1].update(socket_type='Dgram', protocol='Udp')
        with self.assertRaises(ValueError):
            evidence.validate_clients(value['held']['clients'], ['tcp', 'tcp'])

    def test_timeout_diagnostic_and_client_input_are_exact(self):
        for field, altered in (('errors', [dict(code=23, text='wrong')]), ('query_sha256', '0' * 64), ('id', 32501)):
            value = self.observation(); value['replies'][0][field] = altered
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.validate_wire(value, 'deadline')

    def test_original_surviving_promise_must_still_reference_the_same_root(self):
        for change in (lambda v: v['held']['after_first_timeout'].update(active_when_any=0),
                       lambda v: v['held'].update(root_identity_stable=False)):
            value = self.observation('original'); change(value)
            with self.assertRaises(ValueError):
                evidence.validate_original_state(value, ['tcp', 'tcp'])

    def test_native_first_timeout_releases_only_that_callers_receiver_and_permit(self):
        for field, altered in (('waiters', 2), ('receivers', 1), ('flights', 0), ('workers', 0), ('task_finished', True)):
            value = self.observation(); value['native_states'][2][field] = altered
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.validate_native_state(value, 'deadline', 'observer')

    def test_native_warm_selection_and_accounting_are_actual(self):
        for field, altered in (('selected_entries', 0), ('bytes', 0), ('cached', False)):
            value = self.observation(); value['native_states'][-1][field] = altered
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.validate_native_state(value, 'deadline', 'observer')

    def test_missing_phase_and_boolean_zero_are_not_measurements(self):
        for change in (lambda v: v['native_states'].pop(1),
                       lambda v: v['native_states'][0].update(entries=False)):
            value = self.observation(); change(value)
            with self.assertRaises(ValueError):
                evidence.validate_native_state(value, 'deadline', 'observer')

    def test_incomplete_or_nonfinite_clock_is_rejected(self):
        for changed in (None, float('nan'), False):
            value = self.observation(); value['held']['clocks']['release_ms'] = changed
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                evidence.validate_clock(value['held']['clocks'])

    def test_source_and_overlay_bindings_are_required(self):
        for change in (lambda r: r['build']['source_sha256'].pop(evidence.case.RUST_PROBE),
                       lambda r: r['build']['observer'].update(pool_sha256='0' * 64)):
            report = copy.deepcopy(self.report); change(report)
            with self.assertRaises(ValueError):
                evidence.validate(report, require_current=False)

    def test_processes_and_profiles_cannot_be_substituted(self):
        for change in (lambda r: r['results'].pop(),
                       lambda r: r['results'][1]['observation'].update(pid=r['results'][0]['observation']['pid'])):
            report = copy.deepcopy(self.report); change(report)
            with self.assertRaises(ValueError):
                evidence.validate(report, require_current=False)

    def test_measured_comparison_is_not_inferred_from_empty_data(self):
        report = copy.deepcopy(self.report); report['comparison']['paired_replies'] = 0
        with self.assertRaises(ValueError):
            evidence.validate(report, require_current=False)


if __name__ == '__main__':
    unittest.main()
