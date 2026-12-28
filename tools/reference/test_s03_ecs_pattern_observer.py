"""Reject incomplete instruction traces and unsupported ECS pattern claims."""

import copy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import s03_ecs_pattern_observer as proof
from archived_s03_fixture import archived_root


ROOT = archived_root()


def capture_tool():
    spec = spec_from_file_location('ecs_hardware_capture', ROOT / 'tools/decision-coverage/s03_ecs_pattern_observer.py')
    module = module_from_spec(spec)
    with patch.object(sys, 'path', [*sys.path, str(ROOT / 'tools/decision-coverage')]):
        spec.loader.exec_module(module)
    return module


class EcsHardwareObserverControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = ROOT / 'evidence/s03/current'
        read = lambda name: json.loads((folder / f'{name}.json').read_bytes())
        cls.base, cls.shared, cls.source, cls.crosswalk, cls.data = (read(name) for name in
            ('map', 'shared-inventory', 'source-syntax', 'source-crosswalk', 'ecs-pattern-hardware'))

    def check(self, data):
        return proof.validate(ROOT, self.base, self.shared, self.source, self.crosswalk, data)

    def test_exact_daemon_guards_have_one_length_candidate_and_a_visible_variant_gap(self):
        totals = self.check(self.data)
        self.assertEqual(totals, dict(entries=62, normal_returns=62, length_true=30, length_false=32,
                                      variant_true=30, variant_false=0, variant_skipped=32))
        self.assertEqual(self.data['length_pair']['condition'], 'slice length equals one')
        self.assertIsNone(self.data['aggregate_pair_credit'])
        self.assertIn('missing false', self.data['variant_status'])
        self.assertEqual(self.data['existing_profiles_used_as_child_observations'], [])

    def test_source_build_tools_and_scope_cannot_be_substituted(self):
        for field in ('binary_sha256', 'ordinary_sha256', 'review_status', 'scope_status', 'aggregate_slot'):
            data = copy.deepcopy(self.data)
            data[field] = 'changed'
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'inputs or scope'):
                self.check(data)
        for tool in ('llvm-cov', 'llvm-profdata', 'llvm-readobj'):
            data = copy.deepcopy(self.data)
            data['tools'][tool]['sha256'] = '0' * 64
            with self.subTest(tool=tool), self.assertRaisesRegex(ValueError, 'LLVM identity'):
                self.check(data)

    def test_aggregate_release_or_archived_profile_credit_is_rejected(self):
        for field, value in (('aggregate_pair_credit', True), ('release_denominator', 2),
                              ('release_coverage_percent', 100), ('existing_profiles_used_as_child_observations', ['old'])):
            data = copy.deepcopy(self.data)
            data[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'inputs or scope'):
                self.check(data)

    def test_an_extra_or_changed_instruction_guard_return_or_call_is_rejected(self):
        for mutation in ('prefix', 'extra', 'return', 'formula', 'call', 'size'):
            data = copy.deepcopy(self.data)
            mapping = data['mapping']
            if mutation == 'prefix':
                mapping['prefix'][20][1] = 'cmp $0x2,%rax'
            elif mutation == 'extra':
                mapping['prefix'].insert(20, [77, 'jne +0x23d'])
            elif mutation == 'return':
                mapping['normal_returns'].append(1)
            elif mutation == 'formula':
                mapping['formula']['operator'] = 'or'
            elif mutation == 'call':
                mapping['calls']['get_all']['symbol'] = '_R_other'
            else:
                mapping['size'] = float(mapping['size'])
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'topology|relocation'):
                self.check(data)

    def test_partial_or_nested_invocations_and_lost_code_checks_are_rejected(self):
        for mutation in ('return', 'entry', 'thread', 'checks'):
            data = copy.deepcopy(self.data)
            trace = data['trials'][0]['single']['trace']
            if mutation == 'return':
                trace['events'].pop()
            elif mutation == 'entry':
                trace['events'].insert(1, copy.deepcopy(trace['events'][0]))
            elif mutation == 'thread':
                trace['events'][1]['thread'] = 999
            else:
                trace['code_checks'] -= 1
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'invocation|code checks'):
                self.check(data)

    def test_software_breakpoints_changed_runtime_code_or_wrong_observer_are_rejected(self):
        for field, value in (('breakpoint_kind', 'software'), ('code_sha256', '0' * 64),
                              ('observer_sha256', '0' * 64), ('exit', False)):
            data = copy.deepcopy(self.data)
            data['trials'][0]['single']['trace'][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'trace identity|observer source'):
                self.check(data)

    def test_skipped_variant_cannot_be_relabelled_as_an_actual_evaluation(self):
        data = copy.deepcopy(self.data)
        trace = data['trials'][0]['duplicate']['trace']
        length = trace['events'][1]
        event = dict(kind='variant', thread=length['thread'], invocation=length['invocation'],
                     offset=proof.POINTS['variant'], tag=proof.TAG, constant=proof.TAG)
        trace['events'].insert(2, event)
        with self.assertRaisesRegex(ValueError, 'variant value, order or occurrence'):
            self.check(data)

    def test_skipped_first_tag_must_remain_independently_observed_and_fixed(self):
        for value in (None, '0x0000000000000000'):
            data = copy.deepcopy(self.data)
            data['trials'][0]['duplicate']['trace']['events'][1]['first_tag'] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'first-element|fixed wire input'):
                self.check(data)

    def test_raw_profiles_counts_and_application_controls_cannot_be_reused_or_changed(self):
        for mutation in ('profile', 'counts', 'record', 'control', 'ordinary'):
            data = copy.deepcopy(self.data)
            row = data['trials'][0]['single']
            if mutation == 'profile':
                row['profile_sha256'] = row['control_profile_sha256']
            elif mutation == 'counts':
                row['counts']['334.0'][0] += 1
            elif mutation == 'record':
                row['record'][1] += 1
            else:
                row[mutation]['peer_queries'] = []
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'profile reused|observations|control'):
                self.check(data)

    def test_live_checksum_control_must_reject_before_application_startup(self):
        for field, value in (('exit', 0), ('trace_present', True), ('profile_present', True),
                              ('readiness_seen', True), ('category', 'unrelated error')):
            data = copy.deepcopy(self.data)
            data['controls'][0][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'live checksum control'):
                self.check(data)

    def test_changed_raw_profile_is_preserved_instead_of_archived_under_an_old_digest(self):
        module = capture_tool()
        with tempfile.TemporaryDirectory(prefix='.ecs-pattern-test-', dir=ROOT) as directory:
            path = Path(directory) / 'synthetic.profraw'
            digest = sha256(b'original synthetic profile').hexdigest()
            path.write_bytes(b'changed synthetic profile')
            with self.assertRaisesRegex(ValueError, 'changed before archival'):
                module.archive_profile(path, digest)
            self.assertEqual(path.read_bytes(), b'changed synthetic profile')
            self.assertFalse(path.with_name(path.name + '.gz').exists())

    def test_replay_rejects_a_checksum_control_with_other_changed_parameters(self):
        module = capture_tool()
        with tempfile.TemporaryDirectory(prefix='.ecs-pattern-test-', dir=ROOT) as directory:
            folder = Path(directory)
            config = folder / 'observer.json'
            value = dict(symbol='synthetic', code_sha256='1' * 64, points=proof.POINTS)
            config.write_text(json.dumps(value))
            changed = copy.deepcopy(value)
            changed['code_sha256'] = '0' * 64
            changed['points']['length'] += 1
            (folder / 'wrong-code.json').write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError, 'single changed digest'):
                module.checksum_control(None, None, folder, config, replay=True)

    def test_an_old_collector_copy_cannot_record_the_current_collectors_source_digest(self):
        module = capture_tool()
        with tempfile.TemporaryDirectory(prefix='.ecs-pattern-test-', dir=ROOT) as directory:
            path = Path(directory) / 'old-collector.py'
            path.write_text('old observer implementation\n')
            with patch.object(module, '__file__', str(path)), self.assertRaisesRegex(ValueError, 'executing collector'):
                module.collect(None, None, None, replay=True)


if __name__ == '__main__':
    unittest.main()
