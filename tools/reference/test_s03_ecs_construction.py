"""Controls for source-review completeness, witnesses and unsupported closure."""

import copy
import csv
import json
import unittest
from unittest.mock import patch

import s03_ecs_construction as proof

from archived_s03_fixture import archived_root


ROOT = archived_root()


class EcsConstructionControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = json.loads((ROOT / 'evidence/s03/current/source-syntax.json').read_bytes())
        cls.report = json.loads((ROOT / 'evidence/s03/current/ecs-construction.json').read_bytes())
        with (ROOT / proof.REVIEW).open(newline='') as stream:
            cls.table = list(csv.DictReader(stream, delimiter='\t'))

    def check(self, data):
        return proof.validate(ROOT, self.source, data)

    def test_complete_source_review_and_separate_api_observations(self):
        self.assertEqual(self.check(self.report), dict(production_bodies=81, source_anchors=17,
                                                      application_processes=8, privacy_rejections=2,
                                                      daemon_pairs_added=0))

    def test_any_missing_child_module_body_reopens_review(self):
        for path in proof.OWNERS:
            data = [row for row in self.table if not row['id'].startswith(path + ':')]
            with self.subTest(path=path), patch.object(proof.csv, 'DictReader', return_value=data):
                with self.assertRaisesRegex(ValueError, 'missing review body'):
                    proof.source_review(ROOT, self.source)

    def test_duplicate_extra_stale_or_unclassified_review_body_is_rejected(self):
        for mutation in ('duplicate', 'extra', 'body', 'signature', 'role', 'rationale'):
            data = copy.deepcopy(self.table)
            if mutation == 'duplicate':
                data.append(copy.deepcopy(data[0]))
            elif mutation == 'extra':
                data.append(dict(data[0], id='invented'))
            elif mutation == 'body':
                data[0]['body_sha256'] = '0' * 64
            elif mutation == 'signature':
                data[0]['signature_sha256'] = '0' * 64
            elif mutation == 'role':
                data[0]['role'] = 'covered'
            else:
                data[0]['rationale'] = ''
            with self.subTest(mutation=mutation), patch.object(proof.csv, 'DictReader', return_value=data):
                with self.assertRaisesRegex(ValueError, 'review body|rationale'):
                    proof.source_review(ROOT, self.source)

    def test_test_only_module_cannot_be_added_to_production_compiler_inputs(self):
        source = copy.deepcopy(self.source)
        source['retained_compiler_inputs'].append('crates/tdns-wire/src/datagram/measure.rs')
        with self.assertRaisesRegex(ValueError, 'compiler boundary'):
            proof.source_review(ROOT, source)

    def test_changed_source_file_or_body_hash_is_rejected(self):
        for field in ('file', 'body'):
            source = copy.deepcopy(self.source)
            data = source['files'][proof.OWNERS[0]]
            if field == 'file':
                data['source_sha256'] = '0' * 64
            else:
                next(row for row in data['records'] if row['kind'] == 'function_body')['source_sha256'] = '0' * 64
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'source file|source record'):
                proof.source_review(ROOT, source)

    def test_proposal_cannot_become_coverage_or_an_approved_exclusion(self):
        for field, value in (('accepted_infeasibility', True), ('daemon_pair_credit', ['334.0']),
                             ('release_denominator', 2), ('release_coverage_percent', 100),
                             ('review_status', 'approved'), ('remaining_gaps', []), ('assumptions', [])):
            data = copy.deepcopy(self.report)
            data[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'unsupported closure'):
                self.check(data)

    def test_stale_input_missing_field_or_rewritten_review_is_rejected(self):
        for mutation in ('input', 'field', 'review', 'toolchain', 'lock'):
            data = copy.deepcopy(self.report)
            if mutation == 'input':
                data['inputs'][proof.REVIEW] = '0' * 64
            elif mutation == 'field':
                del data['release_denominator']
            elif mutation == 'review':
                data['source_review']['bodies'].pop()
            elif mutation == 'toolchain':
                data['toolchain']['rustc'] = 'rustc 1.102.0-nightly'
            else:
                data['lock']['root_versions_sources_checksums_preserved'] = False
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_missing_trials_or_changed_independent_observations_are_rejected(self):
        for mutation in ('trial', 'case', 'wire', 'variant', 'ecs', 'exit', 'stderr', 'numeric-bool'):
            data = copy.deepcopy(self.report)
            row = data['trials'][0]['component/unknown-8']
            if mutation == 'trial':
                data['trials'].pop()
            elif mutation == 'case':
                data['trials'][0].pop('policy/fresh-query')
            elif mutation == 'wire':
                row['observation']['wire_hex'] = '00'
            elif mutation == 'variant':
                row['observation']['component_pattern'] = True
            elif mutation == 'ecs':
                row['observation']['ecs']['scope_prefix'] = 1
            elif mutation == 'exit':
                row['exit'] = False
            elif mutation == 'stderr':
                row['stderr'] = 'failed'
            else:
                row['observation']['component_pattern'] = 0
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_build_controls_cannot_be_missing_or_numeric_booleans(self):
        for value in (False, 1):
            data = copy.deepcopy(self.report)
            data['checks']['locked_build'] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'probe check'):
                self.check(data)

    def test_normalized_privacy_controls_cannot_claim_an_unrelated_failure(self):
        data = copy.deepcopy(self.report)
        data['privacy_controls']['private-field']['code'] = 'E0432'
        with self.assertRaisesRegex(ValueError, 'privacy control differs'):
            self.check(data)

    def test_raw_compiler_controls_require_exact_code_fixture_and_primary_line(self):
        for label, (code, fixture, line) in proof.CONTROLS.items():
            message = dict(reason='compiler-message', message=dict(level='error', code=dict(code=code),
                           spans=[dict(file_name='fixtures/' + fixture, line_start=line, line_end=line, is_primary=True)]))
            self.assertEqual(proof.diagnostic_control([message], label, 101)['code'], code)
            for mutation in ('code', 'file', 'line', 'primary', 'extra', 'exit'):
                changed = copy.deepcopy(message)
                error = changed['message']
                exit_code = 101
                if mutation == 'code':
                    error['code']['code'] = 'E0432'
                elif mutation == 'file':
                    error['spans'][0]['file_name'] = 'other/' + fixture
                elif mutation == 'line':
                    error['spans'][0]['line_start'] += 1
                elif mutation == 'primary':
                    error['spans'][0]['is_primary'] = False
                elif mutation == 'exit':
                    exit_code = 0
                messages = [changed, copy.deepcopy(changed)] if mutation == 'extra' else [changed]
                with self.subTest(label=label, mutation=mutation), self.assertRaisesRegex(ValueError, 'privacy'):
                    proof.diagnostic_control(messages, label, exit_code)


if __name__ == '__main__':
    unittest.main()
