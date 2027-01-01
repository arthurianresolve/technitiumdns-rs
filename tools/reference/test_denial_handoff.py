"""Reject evidence that hides differences or weakens the complementary Q040 controls."""

import copy
import unittest
from queue import Queue
from unittest.mock import call, patch

from capture_authority_handoff import Daemon, check_quic_sockets
from runtime_test_fixture import check_replay
from denial_replay import pinned
from verify_denial_handoff import (REPORT, REPORT_SHA, DIFFERENCES, SCOPE_GAPS,
                                   BEFORE, BEFORE_SHA, BEFORE_DIFFERENCES, PRE_TTL,
                                   PRE_TTL_SHA, PRE_TTL_DIFFERENCES, COHORTS, check_quiescent,
                                   validate, verify)


QUIC_SAMPLE = ('project_quic_socket_ownership version=1 phase=running sampling=atomic_best_effort '
               'listener_doq_udp_sockets=0 listener_doh3_udp_sockets=0 managed_doq_udp_sockets=0 '
               'native_quic_udp_sockets=unavailable outbound_doh3_udp_sockets=unavailable')


class DenialHandoffTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = pinned(REPORT, REPORT_SHA)

    def rejected(self, suffix, mutate, message):
        record = copy.deepcopy(self.record)
        row = next(r for r in record['passes'][0]['rows'] if r['case'].endswith('/' + suffix))
        mutate(row)
        with self.assertRaisesRegex(ValueError, message):
            validate(record, require_current=False)

    def test_quic_sample_rejects_missing_wrong_phase_nonzero_and_fabricated_zero(self):
        for line in ('resource_budget version=3 phase=running', QUIC_SAMPLE.replace('running', 'shutdown'),
                     QUIC_SAMPLE.replace('sockets=0', 'sockets=1'), QUIC_SAMPLE.replace('unavailable', '0'),
                     QUIC_SAMPLE + ' phase=running'):
            with self.subTest(line=line), self.assertRaises(ValueError):
                check_quic_sockets(line, 'running')
        check_quic_sockets(QUIC_SAMPLE.replace('running', 'shutdown'), 'shutdown')

    def test_resource_snapshot_reads_dnscrypt_and_quic_ownership_before_budget(self):
        daemon = object.__new__(Daemon)
        daemon.events = Queue()
        for line in (
            'dnscrypt_state_ownership unavailable=true reason=feature_disabled',
            QUIC_SAMPLE,
            'resource_budget version=3 phase=running ingress_slots_per_listener=0',
            'client_admission version=1 sampling=best_effort',
            'resource=connection limit=0 in_use=0',
            'resource=stream limit=0 in_use=0',
            'resource=resolver_waiter limit=0 in_use=0',
            'native_resource_budget version=7 workers_in_use=0 flights=0 waiters_in_use=0 '
            'cache_entries=0 cache_reserved_bytes=0 cache_byte_limit=16777216 '
            'cache_expiry_reclaims=0 cache_fifo_evictions=0 '
            'failure_expiry_records=0 failure_byte_limit=1048576 '
            'failure_reserved_bytes=0 failure_fifo_evictions=0 '
            'failure_entries=0 worker_acquisition_waiters=0 quiescent=true',
            'hickory_cache_ownership version=2 sampling=best_effort',
            'native_socket_ownership udp_sockets=0 tcp_streams=0 tcp_connecting=0',
            'forwarder_resource_budget unavailable=true',
            'resource_unmeasured version=4 count=0',
            'process_descriptors version=1 sampling=best_effort',
        ):
            daemon.events.put(line)

        with patch('capture_authority_handoff.check_hickory_cache') as hickory, \
             patch('capture_authority_handoff.check_native_sockets') as sockets:
            sample = daemon.resources('running')

        self.assertEqual(sample['dnscrypt_state_ownership'],
                         {'unavailable': 'true', 'reason': 'feature_disabled'})
        hickory.assert_called_once_with('hickory_cache_ownership version=2 sampling=best_effort', 'running')
        sockets.assert_called_once_with('native_socket_ownership udp_sockets=0 tcp_streams=0 tcp_connecting=0')

    def test_native_v7_quiescence_checks_failure_cache_ownership(self):
        sample = dict(version=7, workers_in_use=0, flights=0, waiters_in_use=0,
                      worker_acquisition_waiters=0, quiescent='true', cache_expiry_reclaims=0,
                      cache_fifo_evictions=0, cache_entries=1, cache_reserved_bytes=128,
                      failure_byte_limit=32768, failure_reserved_bytes=0,
                      failure_expiry_records=0, failure_fifo_evictions=0)
        check_quiescent(sample, byte_limit=32768, budget_version=7)
        for key in ('failure_reserved_bytes', 'failure_expiry_records', 'failure_fifo_evictions'):
            changed = dict(sample, **{key: 1})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'failure-cache byte or eviction'):
                check_quiescent(changed, byte_limit=32768, budget_version=7)

    def test_archived_complement_keeps_disposition_separate(self):
        result = check_replay(self, verify, self.record)
        self.assertEqual((result['processes'], result['question_ids'], result['replies'], result['peers']),
                         (52, 26, 142, 442))
        self.assertEqual(result['accepted_new_ids'], 0)
        self.assertEqual(result['local_authority_replies'], 142)
        self.assertEqual(result['differences'], DIFFERENCES)
        self.assertEqual(result['scope_gaps'], {key: value for key, value in SCOPE_GAPS.items()
                                               if key != 'iteration-policy-limit'})
        self.assertEqual(result['iteration_boundaries'],
                         dict(processes=14, replies=28, local_authority_replies=28, peers=84))

    def test_replay_reads_each_pinned_cohort_once(self):
        with patch('verify_denial_handoff.pinned', wraps=pinned) as read:
            verify(require_current=False)
        expected = [call(c.report, c.digest) for name, c in COHORTS.items() if name != 'current']
        self.assertEqual(read.call_args_list, expected + [call(REPORT, REPORT_SHA)])

    def test_interleaved_dnscrypt_diagnostic_must_report_the_disabled_feature(self):
        record = copy.deepcopy(self.record)
        sample = record['iteration_boundaries'][0]['rows'][0]['replies'][0]['local_after']['budget']
        sample['dnscrypt_state_ownership']['reason'] = 'unknown'
        with self.assertRaisesRegex(ValueError, 'DNSCrypt ownership'):
            validate(record, require_current=False)

    def test_iteration_proof_and_cache_controls(self):
        for index, mutate, message in (
            (2, lambda r: r['replies'][0].update(flags=r['replies'][0]['flags'] & ~32), 'verdict'),
            (3, lambda r: r['replies'][0].update(ede=[6]), 'verdict'),
            (5, lambda r: r['shutdown'].update(failure_entries=0), 'backoff'),
            (6, lambda r: r['replies'][1].update(peer=r['peer']), 'repeat reached'),
            (0, lambda r: r['fixture']['authority'].clear(), 'iteration fixture'),
        ):
            with self.subTest(index=index):
                record = copy.deepcopy(self.record)
                mutate(record['iteration_boundaries'][0]['rows'][index])
                with self.assertRaisesRegex(ValueError, message):
                    validate(record, require_current=False)

    def test_iteration_schedule_requires_fresh_processes_in_both_orders(self):
        record = copy.deepcopy(self.record)
        runs = record['iteration_boundaries']
        runs[1]['rows'][0] = runs[0]['rows'][-1]
        with self.assertRaisesRegex(ValueError, 'process or trust root reused'):
            validate(record, require_current=False)
        runs.pop()
        with self.assertRaisesRegex(ValueError, 'boundary repetition'):
            validate(record, require_current=False)

    def test_expired_proof_does_not_authenticate(self):
        self.rejected('proof-expires-while-held',
                      lambda r: r['replies'][0].__setitem__('flags', r['replies'][0]['flags'] | 32),
                      'observed verdict changed')

    def test_local_authority_is_queried_after_each_resolver_reply(self):
        self.rejected('same-context', lambda r: r['replies'][1].pop('local_authority'),
                      'authority observation is missing')

    def test_local_authority_tracks_publication_after_expiry(self):
        self.rejected('proof-expires-while-held',
                      lambda r: r['replies'][0].__setitem__('local_authority', ['192.0.2.41', 60]),
                      'authority generation')

    def test_local_authority_cannot_consume_recursive_work(self):
        self.rejected('same-context',
                      lambda r: r['replies'][0]['local_after'].__setitem__('requests', 2),
                      'local authority changed resolver counters')

    def test_expiry_timeline_requires_strict_boundary(self):
        def change(row):
            row['fixture']['published_at_ns'] = row['fixture']['held_at_ns']
        self.rejected('clock-and-publication-transition', change, 'strict expiry')

    def test_cancelled_slot_is_released(self):
        self.rejected('one-caller-cancels',
                      lambda r: r['samples']['cancelled']['budget'].__setitem__('waiters_in_use', 2),
                      'cancelled slot')

    def test_foreground_recovers_after_timeout(self):
        self.rejected('worker-times-out', lambda r: r['replies'][-1].__setitem__('rcode', 'SERVFAIL'),
                      'observed verdict changed')

    def test_same_name_required_across_views(self):
        self.rejected('different-view-or-route',
                      lambda r: r['replies'][0].__setitem__('name', 'other.corpus.example.'),
                      'same-name target')

    def test_source_proof_cannot_make_target_warm(self):
        self.rejected('different-view-or-route', lambda r: r['replies'][1].__setitem__('peer', []),
                      'same-name target')

    def test_alternate_trust_root_must_differ(self):
        self.rejected('changed-trust-or-policy',
                      lambda r: r['fixture'].__setitem__('other_anchor_sha256', r['fixture']['anchor_sha256']),
                      'alternate trust root')

    def test_ecs_partition_echo_must_match(self):
        self.rejected('ecs-outside-eligible-scope',
                      lambda r: r['replies'][1]['reply_ecs'][0].__setitem__('address', '203.0.113.10'),
                      'partition echo')

    def test_ecs_must_not_reach_chain_questions(self):
        def change(row):
            event = next(e for e in row['replies'][1]['peer'] if e['kind'] != 'A')
            event['options'].append([8, '00011800cb0071'])
        self.rejected('ecs-outside-eligible-scope', change, 'trust-chain')

    def test_complete_tcp_control_required(self):
        self.rejected('wire-limit', lambda r: r['replies'][1].__setitem__('authority', []),
                      'TCP recovery')

    def test_oversized_proof_not_partially_admitted(self):
        self.rejected('partial-admission', lambda r: r['shutdown'].__setitem__('cache_reserved_bytes', 2000),
                      'cache charge')

    def test_fifo_counter_matches_live_entry_pressure(self):
        self.rejected('eviction-and-expiry',
                      lambda r: r['samples']['warm']['budget'].__setitem__('cache_fifo_evictions', 0),
                      'cache-maintenance counters')

    def test_unrelated_diagnostic_cannot_escape(self):
        self.rejected('client-metadata-and-diagnostic',
                      lambda r: r['replies'][0].__setitem__('additional', [dict(kind='A')]),
                      'peer metadata')

    def test_uppercase_question_is_preserved(self):
        self.rejected('client-metadata-and-diagnostic',
                      lambda r: r['replies'][1].__setitem__('name', r['replies'][0]['name']),
                      'client identity')

    def test_dname_failure_cannot_be_relabelled_as_the_corrected_result(self):
        def change(row):
            reply = row['replies'][0]
            reply.update(rcode='SERVFAIL', flags=0x8182, ede=[6])
        self.rejected('descendant-redirection', change, 'review before changing')

    def test_dname_alias_target_is_checked_against_the_independent_substitution(self):
        def change(row):
            alias = next(r for r in row['replies'][0]['answer'] if r['kind'] == 'CNAME')
            alias['rdata_sha256'] = ['0' * 64]
        self.rejected('descendant-redirection', change, 'DNAME derived answer differs')

    def test_dname_warm_read_requires_no_additional_peer_work(self):
        self.rejected('descendant-redirection',
                      lambda r: r['replies'][1]['peer'].append(copy.deepcopy(r['replies'][0]['peer'][0])),
                      'DNAME warm read refetched')

    def test_dname_alias_ttl_cannot_exceed_the_received_lifetime(self):
        def change(row):
            alias = next(r for r in row['replies'][0]['answer'] if r['kind'] == 'CNAME')
            alias['ttl'] = 61
        self.rejected('descendant-redirection', change, 'DNAME answer lifetime differs')

    def test_dname_before_observation_remains_historical_and_keeps_its_failure(self):
        before = pinned(BEFORE, BEFORE_SHA)
        result = validate(before, require_current=False, cohort='pre-dname')
        self.assertEqual(result['differences'], BEFORE_DIFFERENCES)
        self.assertEqual(result['peers'], 444)
        with self.assertRaisesRegex(ValueError, 'cannot qualify the current runtime'):
            validate(before, cohort='pre-dname')
        with self.assertRaisesRegex(ValueError, 'capture identity differs'):
            validate(before, require_current=False)

    def test_pre_ttl_capture_keeps_its_corrected_dname_and_original_scope(self):
        result = validate(pinned(PRE_TTL, PRE_TTL_SHA), require_current=False, cohort='pre-ttl')
        self.assertEqual(result['differences'], PRE_TTL_DIFFERENCES)
        self.assertEqual(result['peers'], 442)
        with self.assertRaisesRegex(ValueError, 'cannot qualify the current runtime'):
            validate(pinned(PRE_TTL, PRE_TTL_SHA), cohort='pre-ttl')

    def test_capture_metadata_cannot_select_an_unpinned_cohort(self):
        with self.assertRaisesRegex(ValueError, 'unknown Q040 qualification cohort'):
            validate(self.record, require_current=False, cohort=self.record['source_commit'])

    def test_stock_image_identity_is_bound_to_the_selected_cohort(self):
        record = copy.deepcopy(self.record)
        record['build']['binary_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'stock build differs'):
            validate(record, require_current=False)

    def test_archive_version_cannot_replace_current_shutdown(self):
        self.rejected('partial-admission', lambda row: row['shutdown'].update(version=4),
                      'native report version differ')

    def test_historical_handoffs_have_no_current_source_credit(self):
        for name, cohort in COHORTS.items():
            if name == 'current':
                continue
            with self.subTest(cohort=name):
                report = pinned(cohort.report, cohort.digest)
                result = validate(report, require_current=False, cohort=name)
                self.assertEqual(result['peers'], 444 if name == 'pre-dname' else 442)
                self.assertEqual(result['iteration_boundaries'] is not None,
                                 'iteration_boundaries' in report)
                with self.assertRaisesRegex(ValueError, 'cannot qualify the current runtime'):
                    validate(report, cohort=name)

    def test_served_signature_requires_independent_witness(self):
        def change(row):
            rrset = next(rr for e in row['peer'] for rr in e['answer'] + e['authority'] if rr['kind'] == 'RRSIG')
            rrset['rdata_sha256'] = ['0'*64]
        self.rejected('same-context', change, 'independent validation')

    def test_upstream_counter_matches_physical_udp_work(self):
        def change(row):
            phase = row['replies'][-1]['phase']
            row['samples'][phase]['upstream_exchange_attempts'] -= 1
            row['replies'][-1]['local_after']['upstream_exchange_attempts'] -= 1
        self.rejected('same-context', change, 'physical peer')

    def test_process_cannot_be_reused(self):
        record = copy.deepcopy(self.record)
        record['passes'][1]['rows'][0]['process'] = record['passes'][0]['rows'][0]['process']
        with self.assertRaisesRegex(ValueError, 'process or independently generated root reused'):
            validate(record, require_current=False)


if __name__ == '__main__':
    unittest.main()
