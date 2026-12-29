"""Reject incorrect route attribution, referral differences and observation provenance."""

import copy
import json
import unittest

import native_integration_evidence as evidence


class NativeIntegrationControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((evidence.FOLDER / 'report.json').read_bytes())

    def changed(self, change):
        report = copy.deepcopy(self.report); change(report)
        with self.assertRaises((ValueError, KeyError)):
            evidence.validate(report, require_current=False)

    def test_complete_repeated_recorded_source_matrix(self):
        self.assertEqual(evidence.verify_archive(), 38)
        self.assertEqual(sum(r['client_replies'] for r in self.report['runs']), 450)

    def test_current_source_credit_requires_current_runtime(self):
        from runtime_source import same_runtime_source
        if same_runtime_source(evidence.ROOT, self.report['build']['source_commit'], 'HEAD'):
            self.assertEqual(evidence.verify(), 38)
        else:
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
                evidence.verify()

    def test_wrong_peer_with_equal_answer_is_rejected(self):
        self.changed(lambda r: r['runs'][0]['result']['pairs'][1].update(peer='default'))

    def test_changed_route_wire_hash_or_impact_is_rejected(self):
        def altered(report):
            pair = report['runs'][0]['result']['pairs'][0]
            key, = [k for k in pair if k.endswith('sha256')]
            pair[key] = '0' * 64
        self.changed(altered)
        self.changed(lambda r: r['runs'][0]['result'].update(impact={}))

    def test_native_upstream_do_policy_is_checked(self):
        self.changed(lambda r: r['runs'][0]['result']['upstream_do'][0].update(do=False))

    def test_stricter_refusal_cannot_be_reported_as_original_match(self):
        def alter(report):
            row = next(r for r in report['runs'][1]['result'] if r['id'] == 46007 and r['bound'] is False)
            row['reply'][0] = '8180'
        self.changed(alter)

    def test_bound_and_unbound_child_results_are_distinct(self):
        def alter(report):
            rows = report['runs'][1]['result']
            unbound = next(r for r in rows if r['id'] == 46013 and r['bound'] is False)
            bound = next(r for r in rows if r['id'] == 46013 and r['bound'] is True)
            unbound['reply'] = copy.deepcopy(bound['reply'])
        self.changed(alter)

    def test_boolean_selector_and_counter_substitutions_fail(self):
        self.changed(lambda r: r['runs'][1]['result'][0].update(bound=0))
        self.changed(lambda r: r['runs'][0].update(peer_receipts=True))
        self.changed(lambda r: r['runs'][1].update(child_probe_controls=True))
        self.changed(lambda r: r['runs'][0]['result']['upstream_do'][0].update(do=1))

    def test_missing_suite_or_daemon_is_rejected(self):
        self.changed(lambda r: r['runs'].pop())
        self.changed(lambda r: r['runs'][0]['daemon_pids'].pop())

    def test_reused_daemon_or_worker_is_rejected(self):
        self.changed(lambda r: r['runs'][1].update(worker_pid=r['runs'][0]['worker_pid']))
        self.changed(lambda r: r['runs'][0]['daemon_pids'].__setitem__(1, r['runs'][0]['daemon_pids'][0]))

    def test_quiet_windows_are_finite_measured_values(self):
        for value in (0, False, None, float('nan')):
            with self.subTest(value=value):
                self.changed(lambda r: r['runs'][0]['quiet_ms'].__setitem__(0, value))

    def test_missing_namespace_or_child_probe_is_rejected(self):
        self.changed(lambda r: r['runs'][0].update(isolated_loopback=1))
        self.changed(lambda r: r['runs'][1].update(child_probe_controls=0))

    def test_stock_runtime_or_source_substitution_fails(self):
        self.changed(lambda r: r['build']['stock'].update(binary_sha256='0' * 64))
        self.changed(lambda r: r['build']['runtime_source']['objects'].update(crates='0' * 40))
        self.changed(lambda r: r['build']['runtime_source'].update(schema=True))

    def test_versioned_stock_parent_is_bound_to_the_source(self):
        self.changed(lambda r: r['build']['parents']['daemon'].update(sha256='0' * 64))
        self.changed(lambda r: r['build']['parents']['daemon'].update(path='../report.json'))
        self.changed(lambda r: r['build'].pop('parents'))

    def test_original_control_cannot_be_replaced(self):
        self.changed(lambda r: r['control'].update(source_commit='0' * 40))
        self.changed(lambda r: r['control']['results']['routes']['pairs'][0].update(peer='native'))

    def test_raw_digest_and_fabricated_approval_fail(self):
        self.changed(lambda r: r['runs'][0].update(raw_sha256='invalid'))
        self.changed(lambda r: r.update(approval='approved'))
        self.changed(lambda r: r.update(coverage='100%'))

    def test_incomplete_worker_cannot_supply_a_qualified_result(self):
        with self.assertRaisesRegex(ValueError, 'profile differs'):
            evidence.normalize(dict(schema=1, suite='routes', completed=False))

    def test_only_json_loopback_endpoints_are_accepted(self):
        for value in (('127.0.0.1', 12345), ['127.0.0.1', False], ['192.0.2.1', 12345]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                evidence.endpoint(value, '127.0.0.1')


if __name__ == '__main__':
    unittest.main()
