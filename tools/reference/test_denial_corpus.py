"""Mutation checks for the signed ordinary-resolution corpus and its coverage boundaries."""

import copy
import gzip
import json
import unittest

from runtime_test_fixture import check_replay
from denial_corpus_cases import CANDIDATE as ARCHIVED_CANDIDATE, PLAN, cases, corpus_data, identity, steps
from verify_denial_corpus import (ARCHIVE_REPORT_SHA, CURRENT_CANDIDATE, check_exchange,
                                  check_fixture, pinned, validate, verify)


class DenialCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(gzip.decompress((CURRENT_CANDIDATE / 'report.json.gz').read_bytes()))
        cls.plan = json.loads(PLAN.read_bytes())
        cls.order = list(cases())

    def test_archived_report_is_only_valid_for_historical_replay(self):
        archived = pinned(ARCHIVED_CANDIDATE / 'report.json.gz', ARCHIVE_REPORT_SHA)
        validate(archived, require_current=False)
        with self.assertRaisesRegex(ValueError, 'denial capture identity differs'):
            validate(archived, require_current=True)

    def row(self, suffix, variant='base'):
        for index, (case, name) in enumerate(self.order):
            if (case['case_suffix'], name) == (suffix, variant):
                return index, case, copy.deepcopy(self.report['passes'][0]['rows'][index])
        self.fail(f'missing profile {suffix}/{variant}')

    def test_unsupported_nsec3_parameters_reach_the_default_client_deadline(self):
        for run in self.report['passes']:
            rows = [row for row in run['rows'] if '/unknown-algorithm-or-flags:' in row['id']]
            self.assertEqual({row['id'].split(':')[-1] for row in rows}, {'algorithm', 'flags'})
            for row in rows:
                with self.subTest(order=run['order'], case=row['id']):
                    cold, repeat = row['exchanges']
                    self.assertGreaterEqual(cold['elapsed_ns'], 10_000_000_000)
                    self.assertEqual((cold['ede'], repeat['ede']), ([0], [22, 13]))
                    self.assertEqual((len(cold['peer']), len(repeat['peer'])), (1, 0))

    def test_complete_replay_and_original_mapping(self):
        expected = dict(processes=154, replies=322, peer_queries=878, anchors=152)
        self.assertEqual(check_replay(self, verify, self.report), expected)
        corpus = corpus_data()
        mapped = {key for family in corpus['materialized_families'] for key in family['case_ids']}
        replay = {case['case_id'] for case, _ in self.order}
        self.assertEqual((len(mapped), len(replay), len(replay - mapped)), (40, 59, 19))
        self.assertTrue(mapped <= replay)
        self.assertFalse(corpus['independent_review']['approval_received'])

    def test_published_intervals_and_roles_are_frozen(self):
        vectors = corpus_data()['published_rfc5155_oracles']
        by_id = {entry['interval_id']: entry for entry in vectors['intervals']}
        for case, variant in self.order:
            for example in vectors['examples']:
                if example['example_id'] not in case['proof_roles']:
                    continue
                self.assertEqual(case['query'], example['query'])
                proofs = self.plan[identity(case, variant)]['proofs']
                roles = [role for role in example['roles'] if 'interval_ref' in role]
                for rr, role in zip(proofs, roles, strict=True):
                    interval = by_id[role['interval_ref']]
                    self.assertEqual(rr['owner'], interval['owner_name'])
                    self.assertEqual(rr['kind'], 'NSEC3')
                    algo, flag, iterations, salt, successor, *types = rr['data'].lower().split()
                    self.assertEqual((algo, flag, iterations, salt), ('1', '1', '12', 'aabbccdd'))
                    self.assertEqual(successor, interval['next_hash_base32hex'])
                    bitmap = interval['bitmap_constraints_used_by_specification']
                    found = {kind.upper() for kind in types}
                    self.assertTrue(found.issuperset(bitmap.get('contains', [])))
                    self.assertTrue(found.isdisjoint(bitmap.get('excludes', [])))
                    if bitmap.get('empty'):
                        self.assertFalse(found)

    def test_wrong_owner_endpoint_bitmap_and_proof_order(self):
        for key, value in [('owner', 'other.example.'), ('data', 'a.corpus.example. A RRSIG NSEC'),
                           ('data', 'z.corpus.example. CNAME RRSIG NSEC'), ('rdclass', True)]:
            _, case, row = self.row('complete')
            row['authority_data'][1][key] = value
            with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, 'proof owner'):
                check_fixture(row, case, 'base', self.plan[row['id']])
        _, case, row = self.row('valid-shape')
        row['authority_data'][1:3] = reversed(row['authority_data'][1:3])
        with self.assertRaisesRegex(ValueError, 'proof owner'):
            check_fixture(row, case, 'base', self.plan[row['id']])

    def test_selected_signature_and_spare_have_separate_verdicts(self):
        for mutation in ('expiration', 'verdict', 'signer', 'signature_sha256'):
            _, case, row = self.row('valid-selected-plus-unverified-spare')
            spare = next(c for c in row['signature_checks'] if c['verdict'] == 'wrong')
            spare[mutation] = {'expiration': row['generated'], 'verdict': 'valid',
                               'signer': 'example.', 'signature_sha256': '0' * 64}[mutation]
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'signature'):
                check_fixture(row, case, 'base', self.plan[row['id']])

    def test_cold_repeat_and_covered_peer_counts_are_distinct(self):
        for phase in (0, 1, 2):
            index, case, row = self.row('valid-shape')
            events = row['exchanges'][phase]
            if phase == 1:
                events['peer'].append(row['exchanges'][0]['peer'][0])
            else:
                events['peer'].pop(0)
            with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, 'peer work'):
                check_exchange(row, case, 'base', *list(steps(case))[phase], 43000 + 4 * index + phase, events)

    def test_projection_and_request_fidelity(self):
        for change in (lambda r: r.update(flags=r['flags'] ^ 32),
                       lambda r: r.update(query_sha256='0' * 64),
                       lambda r: r['authority'].pop(),
                       lambda r: r['authority'][0].update(ttl=61),
                       lambda r: r['authority'][1].update(rdata_sha256=['0' * 64]),
                       lambda r: r['peer'][0].update(options=[])):
            index, case, row = self.row('complete')
            result = row['exchanges'][0]
            change(result)
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_exchange(row, case, 'base', *next(steps(case)), 43000 + 4 * index, result)

    def test_same_leaf_control_cannot_change_trust_or_reuse_the_good_delegation(self):
        good, _, _ = self.row('anchored-valid')
        bad, _, _ = self.row('same-leaf-wrong-or-changed-ds')
        for field in ('anchor_sha256', 'chain'):
            report = copy.deepcopy(self.report)
            rows = report['passes'][0]['rows']
            if field == 'chain':
                rows[bad]['chain'] = rows[good]['chain']
                rows[bad]['signature_checks'] = rows[good]['signature_checks']
            else:
                rows[bad]['anchor_sha256'] = '0' * 64
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'changed-DS control'):
                validate(report, require_current=False)

    def test_timeout_and_dispatch_cannot_be_reported_as_proof_validation(self):
        for suffix, variant, phase in [('unknown-algorithm-or-flags', 'flags', 0),
                                       ('known-nsec-or-rrsig', 'NSEC-2', 2)]:
            index, case, row = self.row(suffix, variant)
            result = row['exchanges'][phase]
            result.update(flags=0x8182, ede=[6])
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                check_exchange(row, case, variant, *list(steps(case))[phase], 43000 + 4 * index + phase, result)

    def test_reject_reused_process_missing_pass_and_unbound_source(self):
        for change in (lambda r: r['passes'].pop(),
                       lambda r: r['passes'][1]['rows'][0].update(process=r['passes'][0]['rows'][0]['process']),
                       lambda r: r['passes'][1]['rows'].reverse(),
                       lambda r: r['sources'].clear(),
                       lambda r: r['build'].update(features=[])):
            report = copy.deepcopy(self.report)
            change(report)
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate(report, require_current=False)


if __name__ == '__main__':
    unittest.main()
