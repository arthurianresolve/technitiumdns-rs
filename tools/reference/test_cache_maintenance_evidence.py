"""Reject incorrect cache-pressure outcomes, state-test credit and provenance."""

import copy
import json
import unittest
from unittest.mock import patch

import runtime_source

import cache_maintenance_evidence as evidence


class CacheMaintenanceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((evidence.FOLDER / 'report.json').read_bytes())

    def changed(self, change):
        report = copy.deepcopy(self.report); change(report)
        with self.assertRaises((ValueError, KeyError)):
            evidence.validate(report, require_current=False)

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

    def test_complete_repeated_socket_and_library_profiles(self):
        self.assertEqual(evidence.validate(self.report, require_current=False), 8)
        self.assertEqual(sum(r['original_reply_matches'] for r in self.report['daemons']), 8)

    def test_changed_original_reply_or_warm_peer_work_fails(self):
        self.changed(lambda r: r['daemons'][0]['rows'][3].update(response_sha256='0' * 64))
        self.changed(lambda r: r['daemons'][0]['rows'][3].update(peer_requests=1))

    def test_upstream_do_difference_is_explicit(self):
        self.changed(lambda r: r['daemons'][0]['rows'][0].update(upstream_do=False))

    def test_authority_response_and_query_are_retained(self):
        self.changed(lambda r: r['daemons'][0].update(local_query_sha256='0' * 64))
        self.changed(lambda r: r['daemons'][0]['local_response_fields'].__setitem__(0, '8180'))

    def test_quiet_and_age_windows_are_actual_finite_measurements(self):
        for value in (False, None, 0, float('nan')):
            with self.subTest(value=value):
                self.changed(lambda r: r['daemons'][0].update(gap_ms=value))
                self.changed(lambda r: r['daemons'][0].update(local_quiet_ms=value))

    def test_boolean_counts_and_unqualified_isolation_fail(self):
        self.changed(lambda r: r['daemons'][0].update(original_reply_matches=True))
        self.changed(lambda r: r['daemons'][0].update(peer_requests=[1, 1, 1, False]))
        self.changed(lambda r: r['daemons'][0].update(isolated_loopback=1))
        self.changed(lambda r: r['library'][0].update(tests_passed=True))

    def test_missing_profiles_and_reused_processes_fail(self):
        self.changed(lambda r: r['library'].pop())
        self.changed(lambda r: r['daemons'].pop())
        self.changed(lambda r: r['library'][0].update(pid=r['daemons'][0]['daemon_pid']))
        self.changed(lambda r: r['daemons'][1].update(worker_pid=r['daemons'][0]['worker_pid']))

    def test_boundary_sweep_cannot_be_replaced_by_the_old_single_position(self):
        self.assertEqual(self.report['schema'], 2)
        self.changed(lambda r: r['library'][2].update(case=evidence.LEGACY_TESTS[2]))
        self.changed(lambda r: r.update(schema=1))

    def test_library_cases_do_not_transfer_credit(self):
        self.changed(lambda r: r['library'][0].update(case=r['library'][1]['case']))

    def test_versioned_build_roles_and_source_binding_are_required(self):
        for role in ('daemon', 'library'):
            self.changed(lambda r: r['build']['parents'][role].update(sha256='0' * 64))
        self.changed(lambda r: r['build'].pop('parents'))
        self.changed(lambda r: r['build']['parents'].update(library=r['build']['parents']['daemon']))

    def test_stock_binary_or_runtime_substitution_fails(self):
        self.changed(lambda r: r['build']['daemon']['stock'].update(binary_sha256='0' * 64))
        self.changed(lambda r: r['build']['library']['variants']['stock'].update(binary_sha256='0' * 64))
        self.changed(lambda r: r['build']['runtime_source']['objects'].update(crates='0' * 40))
        self.changed(lambda r: r['build']['runtime_source'].update(schema=True))

    def test_raw_log_inventory_and_library_hashes_are_bound(self):
        self.changed(lambda r: r['raw_sha256'].pop('daemon-0.log'))
        self.changed(lambda r: r['raw_sha256'].update({'../outside': '0' * 64}))
        self.changed(lambda r: r['library'][0].update(log_sha256='0' * 64))

    def test_missing_library_execution_or_approval_fails(self):
        self.changed(lambda r: r['library'][0].update(tests_passed=0))
        self.changed(lambda r: r.update(approval='approved'))
        self.changed(lambda r: r.update(coverage='100%'))

    def test_actual_namespace_and_physical_endpoint_are_required(self):
        raw = dict(schema=1, worker_pid=1, daemon_pid=2, parent_netns='net:[1]',
                   worker_netns='net:[1]', daemon_netns='net:[1]')
        with self.assertRaisesRegex(ValueError, 'not isolated'):
            evidence.normalize(raw)
        with self.assertRaises(ValueError):
            evidence.endpoint(['127.0.0.1', False])


if __name__ == '__main__':
    unittest.main()
