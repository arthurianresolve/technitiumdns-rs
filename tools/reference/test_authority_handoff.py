"""Corrupt ownership, timeline and approval evidence independently of the capture."""

import copy
import unittest

from capture_authority_handoff import check_native_sockets
from runtime_test_fixture import check_replay
from denial_replay import pinned
from verify_authority_handoff import REPORT, REPORT_SHA, budget, validate, verify


class SocketFrameTests(unittest.TestCase):
    def test_native_ownership_is_separate_from_forwarder_availability(self):
        sample = ('native_socket_ownership version=1 sampling=best_effort scope=native_non_pool_udp_tcp '
                  'udp_sockets=0 tcp_streams=0 tcp_connecting=0 quiescent=true other_transports=unavailable')
        check_native_sockets(sample)
        for key in ('udp_sockets', 'tcp_streams', 'tcp_connecting'):
            busy = sample.replace(f'{key}=0', f'{key}=1')
            check_native_sockets(busy.replace('quiescent=true', 'quiescent=false'))
            for invalid in (busy, sample.replace(f'{key}=0', ''), sample.replace(f'{key}=0', f'{key}=-1'),
                            sample + f' {key}=0', 'forwarder_resource_budget unavailable=true',
                            'native_socket_ownership unavailable=true'):
                with self.subTest(line=invalid), self.assertRaises(ValueError):
                    check_native_sockets(invalid)


class HandoffTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = pinned(REPORT, REPORT_SHA)

    def rejected(self, mutate, message):
        record = copy.deepcopy(self.record)
        mutate(record)
        with self.assertRaisesRegex(ValueError, message):
            validate(record, require_current=False)

    def test_archived_pairs(self):
        self.assertEqual(check_replay(self, verify, self.record),
                         dict(processes=212, routes=192, referral_replies=960, lifecycle_trials=4))

    def test_missing_pass(self):
        self.rejected(lambda r: r['passes'].pop(), 'independent capture')

    def test_missing_route(self):
        self.rejected(lambda r: r['passes'][0]['routes'].pop(), 'missing route')

    def test_route_changed(self):
        self.rejected(lambda r: r['passes'][0]['routes'][0]['profile'].__setitem__(0, 'https'),
                      'route schedule')

    def test_disabled_report_not_treated_as_zero(self):
        self.rejected(lambda r: r['passes'][0]['lifecycle'][0]['samples']['idle'].__setitem__('budget', {}),
                      'report flag')

    def test_stock_dnscrypt_observation_cannot_be_a_measured_zero(self):
        self.rejected(lambda r: r['passes'][0]['routes'][0]['shutdown'].update(
            dnscrypt_state_ownership=0), 'DNSCrypt ownership')

    def test_cancelled_caller_retains_slot(self):
        self.rejected(lambda r: r['passes'][0]['lifecycle'][1]['samples']['cancel']['budget'].__setitem__(
            'waiters_in_use', 2), 'ownership')

    def test_shared_lookup_takes_second_worker(self):
        self.rejected(lambda r: r['passes'][0]['lifecycle'][1]['samples']['shared']['budget'].__setitem__(
            'workers_in_use', 2), 'ownership')

    def test_retired_entry_remains_charged(self):
        self.rejected(lambda r: r['passes'][0]['lifecycle'][1]['samples']['retired']['budget'].__setitem__(
            'cache_reserved_bytes', 1170), 'still charged')

    def test_refill_charge_changed(self):
        self.rejected(lambda r: r['passes'][0]['lifecycle'][1]['samples']['replaced']['budget'].__setitem__(
            'cache_reserved_bytes', 1171), 'charge changed')

    def test_native_report_version_is_bound(self):
        self.rejected(lambda r: r['passes'][0]['lifecycle'][1]['samples']['cached']['budget'].__setitem__(
            'version', 3), 'current handoff mixes or omits native budget versions')
        self.rejected(lambda r: r['passes'][0]['routes'][0]['shutdown'].update(version=4), 'ownership')

    def test_native_v7_failure_budget_and_evictions_are_checked(self):
        sample = dict(version=7, workers_in_use=0, flights=0, waiters_in_use=0,
                      cache_entries=1, cache_reserved_bytes=128, cache_byte_limit=16777216,
                      cache_expiry_reclaims=0, cache_fifo_evictions=0, failure_entries=0,
                      failure_expiry_records=0,
                      worker_acquisition_waiters=0, quiescent='true', failure_byte_limit=1048576,
                      failure_reserved_bytes=0, failure_fifo_evictions=0,
                      dnscrypt_state_ownership={'unavailable': 'true', 'reason': 'feature_disabled'})
        budget(sample, 7, dnscrypt_reported=True)
        for key, value in (('failure_byte_limit', 1048575),
                           ('failure_reserved_bytes', 1), ('failure_fifo_evictions', 1)):
            changed = dict(sample, **{key: value})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'failure-cache budget'):
                budget(changed, 7, dnscrypt_reported=True)

    def test_unavailable_expiry_measurement_is_not_zero(self):
        self.rejected(lambda r: r['passes'][0]['lifecycle'][1]['samples']['cached']['budget'].__setitem__(
            'cache_expiry_reclaims', None), 'ownership')

    def test_same_key_refill_does_not_count_a_fifo_victim(self):
        self.rejected(lambda r: r['passes'][0]['lifecycle'][1]['samples']['replaced']['budget'].__setitem__(
            'cache_fifo_evictions', 1), 'ownership')

    def test_report_misses_upstream_exchange(self):
        self.rejected(lambda r: r['passes'][0]['routes'][0]['phases'][1]['counters'].__setitem__(
            'upstream_exchange_attempts', 1), 'counter delta')

    def test_deadline_order_unproven(self):
        self.rejected(lambda r: r['passes'][0]['routes'][0]['phases'][3].__setitem__('start_ns', 1),
                      'timing')

    def test_stale_ttl_ignores_override(self):
        self.rejected(lambda r: r['passes'][0]['routes'][2]['phases'][1]['reply'].__setitem__(
            'ttl', 30), 'wire TTL')

    def test_backoff_contacts_peer(self):
        self.rejected(lambda r: r['passes'][0]['routes'][0]['phases'][2].__setitem__('attempts', 3),
                      'physical peer')

    def test_restart_generation_changed(self):
        self.rejected(lambda r: r['passes'][0]['views']['recovered']['127.0.0.2'][1].__setitem__(0, 1),
                      'prefix')

    def test_old_cache_overrides_new_authority(self):
        self.rejected(lambda r: r['passes'][0]['views']['published'].__setitem__(0, '192.0.2.99'),
                      'recursive cache')

    def test_catalogue_takeover_changes_independent_zone(self):
        self.rejected(lambda r: r['passes'][0]['catalogue']['states'][2][0].__setitem__(0, '192.0.2.99'),
                      'catalogue addition')

    def test_competing_writers_both_approved(self):
        self.rejected(lambda r: r['passes'][0]['approvals'].__setitem__('rejected', None),
                      'competing writer')

    def test_reused_process(self):
        self.rejected(lambda r: r['passes'][1]['routes'][0].__setitem__(
            'process', r['passes'][0]['routes'][0]['process']), 'fresh process')

    def test_harness_source_changed(self):
        self.rejected(lambda r: r['sources'].__setitem__('tools/reference/capture_handoff.py', '0'*64),
                      'harness')

    def test_missing_runtime_snapshot(self):
        self.rejected(lambda r: r['build'].__setitem__('runtime_source', None), 'snapshot missing')


if __name__ == '__main__':
    unittest.main()
