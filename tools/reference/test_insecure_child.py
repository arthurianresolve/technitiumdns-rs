"""Reject insecure-child evidence that hides trust, CD, owner or observer gaps."""

import copy
import unittest

from runtime_test_fixture import check_replay
from denial_replay import pinned
from verify_insecure_child import COHORTS, REPORT, REPORT_SHA, quiescent, validate, verify


class InsecureChildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = pinned(REPORT, REPORT_SHA)

    def rejected(self, profile, change, reason, *, order=0):
        record = copy.deepcopy(self.record)
        row = next(row for row in record['passes'][order]['rows'] if row['profile'] == profile)
        change(row)
        with self.assertRaisesRegex(ValueError, reason):
            validate(record, require_current=False)

    def test_complete_replay_and_original_corpus_credit_stay_distinct(self):
        expected = dict(processes=8, question_ids=1, replies=40, peers=104,
                        local_authority_replies=40, accepted_new_ids=0)
        self.assertEqual(check_replay(self, verify, self.record), expected)

    def test_native_v7_quiescence_checks_failure_cache_ownership(self):
        sample = dict(version=7, workers_in_use=0, flights=0, waiters_in_use=0, failure_entries=0,
                      worker_acquisition_waiters=0, cache_expiry_reclaims=0, cache_fifo_evictions=0,
                      cache_entries=0, cache_reserved_bytes=0, quiescent='true',
                      failure_byte_limit=32768, failure_reserved_bytes=0,
                      failure_expiry_records=0, failure_fifo_evictions=0)
        quiescent(sample, 0, 7)
        for key in ('failure_reserved_bytes', 'failure_expiry_records', 'failure_fifo_evictions'):
            changed = dict(sample, **{key: 1})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'failure-cache byte or eviction'):
                quiescent(changed, 0, 7)

    def test_unsigned_child_cannot_inherit_parent_ad(self):
        self.rejected('complete', lambda row: row['replies'][0].update(
            flags=row['replies'][0]['flags'] | 0x20), 'unsigned child AD')

    def test_archive_version_cannot_replace_current_observations(self):
        self.rejected('complete', lambda row: row['shutdown'].update(version=4), 'owner sample differs')
        self.rejected('complete', lambda row: row['initial_observations'].insert(
            0, dict(budget=dict(version=4, quiescent='true'))), 'resource observation differs')

    def test_missing_dnscrypt_diagnostic_rejected_even_in_intermediate_samples(self):
        def remove_diagnostic(row):
            observations = row['initial_observations']
            observations.insert(0, copy.deepcopy(observations[0]))
            del observations[0]['budget']['dnscrypt_state_ownership']
        self.rejected('complete', remove_diagnostic, 'DNSCrypt ownership')

    def test_cd_first_data_cannot_supply_a_later_checked_success(self):
        def change(row):
            reply = row['replies'][2]
            reply.update(rcode='NOERROR', flags=0x8180, ede=[], answer=row['replies'][0]['answer'])
        self.rejected('missing-cpe', change, 'checked/CD client verdict', order=1)

    def test_parent_ds_proof_cannot_be_substituted_with_child_side_data(self):
        def change(row):
            event = next(event for event in row['replies'][0]['peer'] if event['kind'] == 'DS')
            event['role'] = 'child'
        self.rejected('complete', change, 'DS proof was not obtained from its parent side')

    def test_complete_closest_encloser_witness_is_required(self):
        self.rejected('complete', lambda row: row['witnesses'].pop(
            next(i for i, witness in enumerate(row['witnesses']) if witness['kind'] == 'NSEC3')),
            'independent parent proof differs')

    def test_root_and_parent_observers_need_positive_controls(self):
        def change(row):
            row['replies'][0]['peer'] = [event for event in row['replies'][0]['peer']
                                       if not (event['role'] == 'root' and event['kind'] == 'NS')]
        self.rejected('complete', change, 'referral observers were not positively controlled')

    def test_warm_query_must_not_make_new_peer_work(self):
        self.rejected('complete', lambda row: row['replies'][1]['peer'].append(
            copy.deepcopy(row['replies'][0]['peer'][0])), 'warm read refetched')

    def test_cd_inspection_keeps_the_existing_bogus_diagnostic(self):
        self.rejected('missing-cpe', lambda row: row['replies'][2].update(ede=[]),
                      'documented diagnostic')

    def test_cd_before_validation_cannot_invent_a_bogus_diagnostic(self):
        self.rejected('missing-cpe', lambda row: row['replies'][0].update(ede=[6]),
                      'documented diagnostic', order=1)

    def test_local_authority_cannot_consume_recursive_work(self):
        def change(row):
            reply = row['replies'][0]
            reply['after_local']['requests'] += 1
            reply['after_local_observations'][-1]['requests'] += 1
        self.rejected('complete', change, 'local authority changed resolver counters')

    def test_missing_resource_observation_cannot_become_zero(self):
        def change(row):
            reply = row['replies'][0]
            reply['sample']['budget']['flights'] = None
            reply['sample_observations'][-1]['budget']['flights'] = None
        self.rejected('complete', change, 'owner sample differs')

    def test_signature_cannot_move_to_another_owner(self):
        def change(row):
            event = next(event for event in row['replies'][0]['peer'] if event['kind'] == 'DNSKEY')
            signature = next(record for record in event['answer'] if record['kind'] == 'RRSIG')
            signature['owner'] = 'different.example.'
        self.rejected('complete', change, 'signature owner or covered RRset differs')

    def test_binary_identity_is_bound_to_the_frozen_build_record(self):
        record = copy.deepcopy(self.record)
        record['build']['binary_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'stock build differs'):
            validate(record, require_current=False)

    def test_namespace_reuse_is_rejected(self):
        record = copy.deepcopy(self.record)
        record['namespace']['child'] = record['namespace']['parent']
        with self.assertRaisesRegex(ValueError, 'namespace was reused'):
            validate(record, require_current=False)

    def test_historical_captures_retain_their_own_scope_and_image(self):
        for name, cohort in COHORTS.items():
            if name == 'current':
                continue
            with self.subTest(cohort=name):
                report = pinned(cohort.report, cohort.report_digest)
                self.assertEqual(validate(report, require_current=False, cohort=name)['peers'], 104)
                with self.assertRaisesRegex(ValueError, 'cannot qualify the current runtime'):
                    validate(report, cohort=name)
                with self.assertRaisesRegex(ValueError, 'capture identity differs'):
                    validate(report, require_current=False)

    def test_capture_metadata_cannot_select_an_unpinned_cohort(self):
        with self.assertRaisesRegex(ValueError, 'unknown insecure-child qualification cohort'):
            validate(self.record, require_current=False, cohort=self.record['source_commit'])

    def test_process_or_anchor_reuse_is_rejected(self):
        for field in ('process', 'anchor_sha256'):
            record = copy.deepcopy(self.record)
            record['passes'][1]['rows'][0][field] = record['passes'][0]['rows'][0][field]
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'process or trust root reused'):
                validate(record, require_current=False)


if __name__ == '__main__':
    unittest.main()
