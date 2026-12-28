"""Controls for ECS application evidence, rejection boundaries and attribution."""

import copy
import json
import unittest

import s03_ecs_options as proof
from s03_shared_pairs import case_id
from archived_s03_fixture import archived_root
from verify_s03_matrix import slots


ROOT = archived_root()


class EcsOptionControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = ROOT / 'evidence/s03/current'
        read = lambda name: json.loads((folder / f'{name}.json').read_bytes())
        cls.base, cls.extensions, cls.linked, cls.shared, cls.data = (
            read(name) for name in ('map', 'transport-extensions', 'linked', 'shared-inventory', 'ecs-options'))
        cls.source, cls.crosswalk, cls.measurements = (read(name) for name in
                                                    ('source-syntax', 'source-crosswalk', 'shared-measurements'))
        cls.known = slots(cls.shared)

    def check(self, data):
        return proof.validate(ROOT, self.base, self.extensions, self.linked, self.shared, data)

    def pairs(self, measurements=None, reports=None):
        return proof.pair(ROOT, self.source, self.crosswalk, self.known,
                          measurements or self.measurements, reports or {'ecs-options': self.data}, case_id)

    def test_both_builds_and_trials_preserve_independent_bytes_and_observer_limits(self):
        self.assertEqual(self.check(self.data), 8)
        pair = self.pairs()[proof.KEY]
        self.assertEqual(pair['ecs_bound']['maximum_evaluations_per_entry'], 1)
        self.assertEqual(pair['ecs_bound']['preceding_guards'], ['333.0', '334.0'])
        self.assertEqual([endpoint['case_id'] for endpoint in pair['endpoints']],
                         ['S03-ECS-OPTIONS-DUPLICATE', 'S03-ECS-OPTIONS-EMPTY'])
        self.assertIn('no implicit-pattern condition credit', self.data['scope_status'])

    def test_changed_binary_map_source_or_scope_is_rejected(self):
        for field in ('binary_sha256', 'ordinary_sha256', 'map_sha256', 'extensions_sha256', 'shared_sha256',
                      'scope_status', 'review_status'):
            data = copy.deepcopy(self.data)
            data[field] = 'changed'
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'input or scope'):
                self.check(data)
        data = copy.deepcopy(self.data)
        data['inputs'][next(iter(data['inputs']))] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'input or scope'):
            self.check(data)

    def test_reply_work_ordinary_build_and_quiet_window_cannot_be_fabricated(self):
        for case, field, value in (('duplicate', 'peer_queries', ['00']), ('surplus', 'response_hex', ''),
                                   ('empty', 'observation_window_ms', 0), ('single', 'query_hex', '00'),
                                   ('single', 'reply_source_matches', 1), ('empty', 'exit', False)):
            for build in ('outcome', 'ordinary'):
                data = copy.deepcopy(self.data)
                data['trials'][0][case][build][field] = value
                with self.subTest(case=case, field=field, build=build), self.assertRaises(ValueError):
                    self.check(data)

    def test_lost_cases_and_reused_profiles_are_rejected(self):
        for mutation in ('case', 'profile'):
            data = copy.deepcopy(self.data)
            if mutation == 'case':
                data['trials'][1].pop('duplicate')
            else:
                data['trials'][1]['empty']['profile_sha256'] = data['trials'][0]['empty']['profile_sha256']
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_malformed_option_cannot_gain_helper_execution(self):
        data = copy.deepcopy(self.data)
        data['trials'][0]['surplus']['shared']['333.0'] = [1, 0, 1]
        with self.assertRaises(ValueError):
            self.check(data)

    def test_mixed_or_skipped_helper_guards_cannot_identify_the_first_entry(self):
        digest = self.data['trials'][0]['duplicate']['profile_sha256']
        for key in ('333.0', '334.0', '335.0'):
            measured = copy.deepcopy(self.measurements)
            measured['profiles'][digest][key][0] += 1
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'homogeneous guards'):
                self.pairs(measurements=measured)

    def test_repeated_async_or_reassigned_source_context_cannot_borrow_the_bound(self):
        bound = proof.source_bound(ROOT, self.source, self.crosswalk, self.known)
        for mutation in ('repeat', 'async', 'owner'):
            source = copy.deepcopy(self.source)
            records = source['files'][self.known[proof.KEY][0]['path']]['records']
            body, = [row for row in records if row['id'] == bound['function_body']]
            if mutation == 'repeat':
                records.append(dict(id='synthetic-repetition-control', kind='repeat_region', location=body['location']))
            elif mutation == 'async':
                body['detail']['asynchronous'] = True
            else:
                body['detail']['name'] = 'another_helper'
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                proof.source_bound(ROOT, source, self.crosswalk, self.known)

    def test_pair_requires_distinct_trials_and_passing_application_endpoints(self):
        for mutation in ('trial', 'profile', 'application'):
            data = copy.deepcopy(self.data)
            if mutation == 'trial':
                data['trials'].pop()
            elif mutation == 'profile':
                data['trials'][1]['empty']['profile_sha256'] = data['trials'][0]['empty']['profile_sha256']
            else:
                data['trials'][0]['duplicate']['outcome']['peer_queries'] = ['00']
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.pairs(reports={'ecs-options': data})


if __name__ == '__main__':
    unittest.main()
