"""Reject incorrect wire matches, view reuse, observation windows and provenance."""

import copy
import json
import unittest
from unittest.mock import patch

import runtime_source

import doq_views_evidence as evidence


class DoqViewControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((evidence.FOLDER / 'report.json').read_bytes())

    def changed(self, change):
        report = copy.deepcopy(self.report)
        change(report)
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

    def test_complete_repeated_source_bound_matrix(self):
        self.assertEqual(evidence.validate(self.report, require_current=False), 8)
        self.assertEqual(sum(r['matching_client_replies'] for r in self.report['runs']), 56)

    def test_cross_view_connection_sharing_is_rejected(self):
        self.changed(lambda r: r['runs'][1]['steps'][2]['peers'][0].update(connection=0))

    def test_connection_summary_does_not_replace_actual_peer_mapping(self):
        self.changed(lambda r: r['runs'][1]['peer_connections_by_step'].__setitem__(2, [0]))

    def test_missing_and_reordered_profiles_fail(self):
        self.changed(lambda r: r['runs'].pop())
        self.changed(lambda r: r['runs'].reverse())

    def test_client_or_peer_wire_mismatch_fails(self):
        self.changed(lambda r: r['runs'][0]['steps'][0].update(response_sha256='0' * 64))
        self.changed(lambda r: r['runs'][1]['steps'][0]['peers'][0].update(query_sha256='0' * 64))

    def test_warm_peer_work_cannot_be_hidden_by_totals(self):
        def extra(report):
            row = report['runs'][0]
            row['steps'][4]['peers'] = copy.deepcopy(row['steps'][0]['peers'])
        self.changed(extra)

    def test_wrong_client_view_is_rejected(self):
        self.changed(lambda r: r['runs'][0]['steps'][2].update(client='127.0.0.31'))

    def test_reused_or_server_initiated_stream_is_rejected(self):
        def duplicate(report):
            row = report['runs'][1]
            row['steps'][1]['peers'][0]['stream'] = row['steps'][0]['peers'][0]['stream']
        self.changed(duplicate)
        self.changed(lambda r: r['runs'][1]['steps'][0]['peers'][0].update(stream=1))

    def test_quiet_window_is_measured_and_finite(self):
        for value in (0, False, None, float('nan')):
            with self.subTest(value=value):
                self.changed(lambda r: r['runs'][0]['steps'][4].update(observed_ms=value))

    def test_process_and_worker_reuse_is_rejected(self):
        self.changed(lambda r: r['runs'][1].update(daemon_pid=r['runs'][0]['daemon_pid']))
        self.changed(lambda r: [row.update(worker_pid=r['runs'][0]['worker_pid']) for row in r['runs']])

    def test_boolean_counts_and_identities_fail(self):
        for field in ('connections', 'matching_client_replies', 'daemon_pid', 'worker_pid'):
            with self.subTest(field=field):
                self.changed(lambda r: r['runs'][0].update({field: True}))
        self.changed(lambda r: r['runs'][0].update(reuse=0))
        self.changed(lambda r: r['runs'][0]['steps'][0]['peers'][0].update(connection=False))

    def test_unqualified_namespace_is_rejected(self):
        self.changed(lambda r: r['runs'][0].update(isolated_loopback=1))

    def test_boolean_connection_summary_and_integer_switch_fail(self):
        self.changed(lambda r: r['runs'][0]['peer_connections_by_step'].__setitem__(0, [False]))
        self.changed(lambda r: r['control']['summary']['runs'][0].update(reuse=0))

    def test_build_counts_and_runtime_schema_have_exact_types(self):
        self.changed(lambda r: r['build']['stock'].update(exit_code=False))
        self.changed(lambda r: r['build']['runtime_source'].update(schema=True))

    def test_source_reference_and_binary_substitution_fail(self):
        self.changed(lambda r: r.update(reference_sha256='0' * 64))
        self.changed(lambda r: r['build']['stock'].update(binary_sha256='0' * 64))
        self.changed(lambda r: r['build']['runtime_source']['objects'].update(crates='0' * 40))

    def test_versioned_build_parent_cannot_be_substituted(self):
        self.changed(lambda r: r['build']['parents']['daemon'].update(sha256='0' * 64))
        self.changed(lambda r: r['build']['parents']['daemon'].update(path='../report.json'))
        self.changed(lambda r: r['build'].pop('parents'))

    def test_control_cannot_be_regenerated_from_new_output(self):
        self.changed(lambda r: r['control']['summary']['runs'][1].update(connections=1))
        self.changed(lambda r: r['control'].update(driver_sha256='0' * 64))

    def test_raw_inventory_and_trace_bindings_are_complete(self):
        self.changed(lambda r: r['raw_sha256'].pop('0/0.json'))
        self.changed(lambda r: r['raw_sha256'].update({'../../outside': '0' * 64}))
        self.changed(lambda r: r['runs'][0].update(raw_sha256='0' * 64))

    def test_new_approval_or_coverage_claims_are_rejected(self):
        self.changed(lambda r: r.update(approval='approved'))
        self.changed(lambda r: r.update(coverage='100%'))

    def test_raw_metadata_does_not_infer_namespace_or_endpoint(self):
        base = dict(schema=1, reuse=False, worker_pid=1, daemon_pid=2,
                    parent_netns='net:[1]', worker_netns='net:[1]', daemon_netns='net:[1]')
        with self.assertRaisesRegex(ValueError, 'not isolated'):
            evidence.normalize(base)
        for value in (['127.0.0.1', False], ['192.0.2.1', 12345]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                evidence.endpoint(value, '127.0.0.1')


if __name__ == '__main__':
    unittest.main()
