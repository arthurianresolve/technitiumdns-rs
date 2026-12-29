"""Keep archived work contracts and reject incomplete authenticated-key traces."""

from copy import deepcopy
import json
import unittest

import compare_resolver_negative_candidate as check


class SignedNegativeCandidateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archive = json.loads(
            (check.EVIDENCE / 'resolver-negative-daemon-candidate-dot.json').read_bytes())
        cls.fixtures = check.inputs_and_references()

    def raw(self, profile):
        raw = {'case': self.archive['case'], **deepcopy(self.archive['trials'])}
        if profile == check.REUSE_PROFILE:
            for trial in raw['ordinary'] + raw['semantic']:
                # Model the source change's removal of the second child-key lookup.
                peer = trial['peer']
                last = max(i for i, row in enumerate(peer)
                           if row['name'] == 'lab.example.com.' and row['type'] == 48)
                del peer[last]
        return raw

    def test_all_historical_candidates_keep_their_original_contract(self):
        paths = list(check.EVIDENCE.glob('resolver-negative-daemon-candidate*.json'))
        self.assertGreaterEqual(len(paths), 8)
        for path in paths:
            report = json.loads(path.read_bytes())
            if 'provenance' not in report:
                continue
            with self.subTest(path=path.name):
                check.validate_report(report, require_current=False)

    def test_profile_is_selected_by_the_implementation_commit(self):
        self.assertEqual(check.peer_work_profile(self.archive['provenance']['source_commit']),
                         check.LEGACY_PROFILE)
        self.assertEqual(check.peer_work_profile(check.DNSKEY_REUSE_COMMIT), check.REUSE_PROFILE)

    def test_both_profiles_preserve_the_independent_client_oracles(self):
        for profile in (check.LEGACY_PROFILE, check.REUSE_PROFILE):
            with self.subTest(profile=profile):
                result = check.validate(self.raw(profile), *self.fixtures, profile=profile)
                self.assertEqual([len(trial['peer']) for trial in
                                  result['ordinary'] + result['semantic']],
                                 [9, 11, 9, 12, 9, 9] if profile == check.LEGACY_PROFILE
                                 else [8, 10, 8, 11, 8, 8])

    def test_profiles_cannot_accept_each_others_fetch_counts(self):
        for actual, expected in ((check.LEGACY_PROFILE, check.REUSE_PROFILE),
                                 (check.REUSE_PROFILE, check.LEGACY_PROFILE)):
            with self.subTest(actual=actual), self.assertRaisesRegex(ValueError, 'peer row shape'):
                check.validate(self.raw(actual), *self.fixtures, profile=expected)

    def test_removed_root_key_cannot_be_hidden_by_an_extra_ds_query(self):
        raw = self.raw(check.REUSE_PROFILE)
        root = next(row for row in raw['ordinary'][0]['peer']
                    if row['name'] == '.' and row['type'] == 48)
        root['name'], root['type'] = 'com.', 43
        with self.assertRaisesRegex(ValueError, 'peer trust-chain work'):
            check.validate(raw, *self.fixtures, profile=check.REUSE_PROFILE)

    def test_client_oracle_still_rejects_a_changed_authenticated_verdict(self):
        raw = self.raw(check.REUSE_PROFILE)
        raw['ordinary'][0]['replies'][0]['ad'] = False
        with self.assertRaisesRegex(ValueError, 'ordinary reply differs'):
            check.validate(raw, *self.fixtures, profile=check.REUSE_PROFILE)

    def test_report_cannot_select_a_new_profile_for_an_old_source(self):
        report = deepcopy(self.archive)
        report['peer_work_profile'] = check.REUSE_PROFILE
        with self.assertRaisesRegex(ValueError, 'profile differs from its source era'):
            check.validate_report(report, require_current=False)

    def test_new_source_era_requires_the_complete_vendor_snapshot(self):
        build = deepcopy(self.archive['provenance'])
        build['source_commit'] = check.DNSKEY_REUSE_COMMIT
        with self.assertRaisesRegex(ValueError, 'requires a full runtime source snapshot'):
            check.validate_provenance(build, require_current=False)

    def test_unrecognized_work_profile_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'peer-work profile differs'):
            check.validate(self.raw(check.REUSE_PROFILE), *self.fixtures, profile='permissive')
