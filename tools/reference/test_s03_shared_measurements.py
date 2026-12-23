"""Reject missing observations, counter substitution and stale shared replays."""

import copy
import json
import unittest

from s03_linked_counters import selected
from s03_shared_measurements import SUPPLEMENTS, profile_cases, validate
from verify_current_transport import GROUPS, ROOT
from verify_s03_matrix import slots


def read(name):
    return json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())


class SharedMeasurementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base, cls.shared, cls.transport = (read(name) for name in ('map', 'shared-inventory', 'transport-extensions'))
        cls.reports = {name: read(name) for name in (*GROUPS, *SUPPLEMENTS)}
        cls.data = read('shared-measurements')

    def check(self, data, reports=None):
        return validate(ROOT, self.base, self.shared, self.transport, reports or self.reports, data)

    def test_all_cases_have_observations_without_pair_credit(self):
        totals = self.check(self.data)
        self.assertEqual(totals['profiles'], len(profile_cases(self.reports)))
        self.assertEqual(totals['compiled_slots'], 772)
        self.assertEqual(totals['slots_without_linked_records'], 92)
        self.assertEqual(sum(totals.get(key, 0) for key in ('both_outcomes', 'only_true', 'only_false', 'not_evaluated')) + 92, 772)
        self.assertEqual(self.data['pair_status'], 'no condition-pair credit')

    def test_missing_unknown_and_reused_profiles_are_rejected(self):
        for mutation in ('omit', 'extra'):
            data = copy.deepcopy(self.data)
            digest = next(iter(data['profiles']))
            if mutation == 'omit':
                data['profiles'].pop(digest)
            else:
                data['profiles']['0' * 64] = data['profiles'][digest]
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'profiles differ'):
                self.check(data)
        reports = copy.deepcopy(self.reports)
        report = next(iter(reports.values()))
        next(iter(report['trials'][1].values()))['profile_sha256'] = next(iter(report['trials'][0].values()))['profile_sha256']
        with self.assertRaisesRegex(ValueError, 'reused'):
            profile_cases(reports)

    def test_counterless_copies_cannot_receive_zeroes_or_another_symbols_counts(self):
        ref, keys = next((ref, keys) for ref, keys in selected(self.shared).items()
                         if not self.shared['linked']['symbols'][ref]['blocks'])
        for triple in ([0, 0, 0], [1, 0, 1]):
            data = copy.deepcopy(self.data)
            next(iter(data['profiles'].values()))[keys[0]] = triple
            with self.subTest(triple=triple), self.assertRaisesRegex(ValueError, 'counterless'):
                self.check(data)
        data = copy.deepcopy(self.data)
        data['records'][ref] = ['0x0000000000000001', 1, 1]
        with self.assertRaisesRegex(ValueError, 'counterless'):
            self.check(data)

    def test_raw_layout_cfg_size_and_multiplicity_must_match_linked_records(self):
        ref = next(ref for ref, record in self.data['records'].items() if record)
        for index, value in ((0, '0x0000000000000001'), (1, 0), (1, True), (2, 0), (2, True)):
            data = copy.deepcopy(self.data)
            data['records'][ref][index] = value
            with self.subTest(index=index, value=value), self.assertRaisesRegex(ValueError, 'layout differ'):
                self.check(data)

    def test_raw_symbol_inventory_cannot_be_truncated(self):
        data = copy.deepcopy(self.data)
        data['records'].pop(next(iter(data['records'])))
        with self.assertRaisesRegex(ValueError, 'symbols differ'):
            self.check(data)

    def test_ecs_application_report_and_shared_replay_cannot_diverge(self):
        reports = copy.deepcopy(self.reports)
        reports['ecs-options']['trials'][0]['duplicate']['shared']['335.0'][0] += 1
        with self.assertRaisesRegex(ValueError, 'ECS shared observations differ'):
            self.check(self.data, reports)

    def test_ede_application_report_and_shared_replay_cannot_diverge(self):
        reports = copy.deepcopy(self.reports)
        reports['ede-options']['trials'][0]['short']['shared']['375.0'][0] += 1
        with self.assertRaisesRegex(ValueError, 'EDE shared observations differ'):
            self.check(self.data, reports)

    def test_counter_triples_reject_unknown_slots_negative_boolean_and_implicit_zero(self):
        for mutation in ('unknown', 'negative', 'boolean', 'zero', 'short'):
            data = copy.deepcopy(self.data)
            counts = next(row for row in data['profiles'].values() if row)
            key = next(iter(counts))
            if mutation == 'unknown':
                counts['9999.0'] = [1, 0, 1]
            elif mutation == 'negative':
                counts[key][0] = -1
            elif mutation == 'boolean':
                counts[key][0] = True
            elif mutation == 'zero':
                counts[key] = [0, 0, 0]
            else:
                counts[key] = [1, 0]
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_each_compiled_symbol_retains_one_entry_count(self):
        names = selected(self.shared)
        keys = next(keys for keys in names.values() if len(keys) > 1
                    and any(row.get(keys[0], [0, 0, 0])[2] for row in self.data['profiles'].values()))
        data = copy.deepcopy(self.data)
        counts = next(row for row in data['profiles'].values() if row.get(keys[0], [0, 0, 0])[2])
        counts[keys[0]][2] += 1
        with self.assertRaisesRegex(ValueError, 'function count differs'):
            self.check(data)

    def test_shared_symbol_entries_agree_with_the_original_case(self):
        symbols = {occurrence['compiled_occurrence'] for _, occurrence in slots(self.shared).values()}
        original = next(key for key, (_, occurrence) in slots(self.base).items()
                        if occurrence['compiled_occurrence'] in symbols)
        reports = copy.deepcopy(self.reports)
        row = next(iter(next(iter(reports.values()))['trials'][0].values()))
        row['counts'][original] = [0, 0, row['counts'].get(original, [0, 0, 0])[2] + 1]
        with self.assertRaisesRegex(ValueError, 'caller function count differs'):
            self.check(self.data, reports)

    def test_changed_binary_sources_collector_tools_and_acceptance_are_rejected(self):
        for mutation in ('binary', 'source', 'tool', 'approved', 'pair', 'statistics'):
            data = copy.deepcopy(self.data)
            if mutation == 'binary':
                data['binary_sha256'] = '0' * 64
            elif mutation == 'source':
                key = 'evidence/s03/current/shared-inventory.json'
                data['inputs'][key] = '0' * 64
            elif mutation == 'tool':
                data['llvm_cov_sha256'] = '0' * 64
            elif mutation == 'approved':
                data['review_status'] = 'approved'
            elif mutation == 'pair':
                data['pair_status'] = 'covered'
            else:
                data['totals']['slots_without_linked_records'] = False
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)
