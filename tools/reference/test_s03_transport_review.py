"""Mutate the supplementary transport evidence below its aggregate digest."""

import json
import unittest

from s03_transport_review import check_inventory, check_profiles, review, singletons
from verify_current_transport import GROUPS
from archived_s03_fixture import archived_root


ROOT = archived_root()


def read(name):
    return json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())


class TransportReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = read('map')
        cls.audit = read('scopes')
        cls.linked = read('linked')
        cls.reports = {group: read(group) for group in GROUPS}

    def test_inventory_is_disjoint_and_matches_each_source_span(self):
        for mutation in ('primary', 'omitted', 'folded', 'end', 'duplicate'):
            with self.subTest(mutation=mutation):
                data = read('transport-extensions')
                sites = data['sites']
                first = sites[0]['occurrences'][0]
                if mutation == 'primary':
                    primary = self.base['sites'][0]['occurrences'][0]
                    first.update({k: primary[k] for k in ('compiled_occurrence', 'branch_index')})
                elif mutation == 'omitted':
                    sites.pop()
                elif mutation == 'folded':
                    next(s for s in sites if 'folded' in s)['folded'] = first['compiled_occurrence']
                elif mutation == 'end':
                    first['end_column'] += 1
                else:
                    sites[1]['occurrences'][1] = sites[1]['occurrences'][0]
                with self.assertRaises(ValueError):
                    check_inventory(ROOT, self.base, self.audit, data)

    def test_profile_and_symbol_correspondence(self):
        for mutation in ('missing', 'unknown', 'entries', 'counter', 'repeat', 'layout'):
            with self.subTest(mutation=mutation):
                data = read('transport-extensions')
                profiles = data['profiles']
                digest = self.reports['admission']['trials'][0]['native/h3/post']['profile_sha256']
                if mutation == 'missing':
                    profiles.pop(digest)
                elif mutation == 'unknown':
                    profiles[digest]['500.0'] = [0, 0, 1]
                elif mutation == 'entries':
                    profiles[digest]['6.0'][2] += 1
                elif mutation == 'counter':
                    profiles[digest]['6.0'][1] = True
                elif mutation == 'repeat':
                    profiles[digest]['6.0'] = [1, 0, 1]
                else:
                    blocks = next(r['blocks'] for r in data['linked']['symbols'].values() if r['blocks'])
                    blocks[0][0] = self.linked['counters']
                if mutation in ('unknown', 'entries', 'counter'):
                    other = self.reports['admission']['trials'][1]['native/h3/post']['profile_sha256']
                    profiles[other] = profiles[digest]
                with self.assertRaises(ValueError):
                    check_profiles(self.base, data, self.reports, self.linked)

    def test_pairs_require_one_evaluation_in_each_named_trial(self):
        for group, case, key in (
            ('streams', 'native/h3/post', '5.1'),
            ('admission', 'native/h3/empty', '6.0'),
            ('admission', 'native/h3/post', '13.0'),
            ('listeners', 'native/proxy-tcp/untrusted', '78.0'),
            ('listeners', 'configured/proxy-tcp/open', '78.1'),
            ('streams', 'native/proxy-tcp/good', '79.0'),
            ('streams', 'configured/proxy-tcp/good', '79.1'),
        ):
            with self.subTest(case=case):
                profiles = read('transport-extensions')['profiles']
                digest = self.reports[group]['trials'][1][case]['profile_sha256']
                profiles[digest][key] = [1, 1, 2]
                with self.assertRaisesRegex(ValueError, 'invocation'):
                    singletons(profiles, self.reports)

    def test_review_is_reproducible_without_prior_verdicts(self):
        actual = review(
            ROOT, self.base, self.audit, read('transport-extensions'), self.reports, self.linked,
            http=read('http'), proxy=read('proxy'), http_upstream=read('http-upstream'),
            bind=read('bind'), dot_live=read('dot-live'), proxy_fields=read('proxy-fields'),
        )
        self.assertEqual(actual, read('transport-review'))
        self.assertEqual(len(actual['slots']), 107)
        for row in actual['slots'].values():
            self.assertEqual('pair' in row, row['status'] == 'candidate pair')
            self.assertEqual(row['trials'] is None, row['status'] == 'no linked counter')
