"""Controls for CLI provenance, process outcomes and actual occurrence counts."""

import copy
import json
import unittest

from s03_cli_cases import CASES
from s03_cli_review import validate
from s03_linked_counters import selected
from verify_current_transport import ROOT


class CliEvidenceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = ROOT / 'evidence/s03/current'
        read = lambda name: json.loads((folder / f'{name}.json').read_bytes())
        cls.base, cls.extensions, cls.linked, cls.data = (
            read(name) for name in ('map', 'transport-extensions', 'linked', 'cli'))

    def check(self, data):
        return validate(ROOT, self.base, self.extensions, self.linked, data)

    def test_all_cases_have_two_trials_on_both_builds_and_no_protocol_claim(self):
        self.assertEqual(self.check(self.data), 108)
        self.assertEqual(len(CASES), 54)
        self.assertEqual(self.data['review_status'], 'pending independent review')
        self.assertIn('no DNS exchange or protocol claim', self.data['scope_status'])

    def test_changed_binary_map_or_tool_inputs_are_rejected(self):
        for key in ('binary_sha256', 'ordinary_sha256', 'map_sha256', 'extensions_sha256'):
            data = copy.deepcopy(self.data)
            data[key] = '0'*64
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'input or scope'):
                self.check(data)
        data = copy.deepcopy(self.data)
        data['inputs'][next(iter(data['inputs']))] = '0'*64
        with self.assertRaisesRegex(ValueError, 'input or scope'):
            self.check(data)

    def test_missing_cases_and_reused_or_malformed_profiles_are_rejected(self):
        for mutation in ('case', 'profile', 'malformed'):
            data = copy.deepcopy(self.data)
            if mutation == 'case':
                data['trials'][1].pop('base')
            elif mutation == 'profile':
                data['trials'][1]['base']['profile_sha256'] = data['trials'][0]['base']['profile_sha256']
            else:
                data['trials'][0]['base']['profile_sha256'] = 'missing'
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_instrumented_and_ordinary_outcomes_are_both_checked_in_each_trial(self):
        for trial in range(2):
            for field in ('outcome', 'ordinary'):
                data = copy.deepcopy(self.data)
                data['trials'][trial]['base'][field]['exit'] = 1
                with self.subTest(trial=trial, field=field), self.assertRaises(ValueError):
                    self.check(data)

    def test_rejection_text_exit_status_and_readiness_are_not_interchangeable(self):
        for key, value in (('exit', 0), ('stderr', ''), ('readiness', ['admin', 'DNS'])):
            data = copy.deepcopy(self.data)
            data['trials'][0]['health/missing']['outcome'][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'application outcome'):
                self.check(data)

    def test_bad_counter_shapes_and_boolean_numbers_are_rejected(self):
        for field in ('counts', 'extensions'):
            for value in ([0, 0], [False, 0, 1], [-1, 0, 1], [0, 0, 0]):
                data = copy.deepcopy(self.data)
                row = data['trials'][0]['base'][field]
                row[next(iter(row))] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    self.check(data)

    def test_counterless_symbols_cannot_receive_an_observation(self):
        for mapping, field, inventory in ((self.base, 'counts', self.linked['symbols']),
                                          (self.extensions, 'extensions', self.extensions['linked']['symbols'])):
            ref, keys = next((ref, keys) for ref, keys in selected(mapping).items() if not inventory[ref]['blocks'])
            data = copy.deepcopy(self.data)
            for key in keys:
                data['trials'][0]['base'][field][key] = [0, 0, 1]
            with self.subTest(field=field, ref=ref), self.assertRaises(ValueError):
                self.check(data)

    def test_missing_function_entries_and_unknown_occurrences_are_rejected(self):
        for mutation in ('entry', 'unknown'):
            data = copy.deepcopy(self.data)
            counts = data['trials'][0]['base']['counts']
            if mutation == 'entry':
                counts[next(iter(counts))][2] += 1
            else:
                counts['9999.0'] = [1, 0, 1]
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_only_the_admin_only_success_may_omit_transport_observations(self):
        for trial in range(2):
            self.assertEqual(self.data['trials'][trial]['no-listener']['extensions'], {})
            self.assertEqual(self.data['trials'][trial]['no-listener']['outcome'],
                             {'exit': 0, 'stderr': '', 'readiness': ['admin']})
            data = copy.deepcopy(self.data)
            data['trials'][trial]['base']['extensions'] = {}
            with self.subTest(trial=trial), self.assertRaisesRegex(ValueError, 'invalid branch slot'):
                self.check(data)

    def test_approval_and_scope_promotion_are_rejected(self):
        for key, value in (('review_status', 'approved'), ('scope_status', 'all TLS protocols verified')):
            data = copy.deepcopy(self.data)
            data[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'input or scope'):
                self.check(data)
