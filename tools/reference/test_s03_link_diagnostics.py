"""Keep linker absence distinct from measured zero and reject unsound exclusions."""

import copy
from hashlib import md5
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from s03_link_diagnostics import FUNCTION, PROFILE, inspect, validate, validate_static
from verify_current_transport import ROOT


class LinkDiagnosticControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = json.loads((ROOT/'evidence/s03/current/map.json').read_bytes())
        cls.data = json.loads((ROOT/'evidence/s03/current/link-diagnostics.json').read_bytes())

    def check(self, data):
        return validate(ROOT, self.base, data)

    def test_control_runs_keep_missing_zero_and_evaluated_distinct(self):
        self.assertEqual(self.check(self.data), 24)
        controls = self.data['controls']
        self.assertIsNone(controls['discarded']['trials'][0]['true']['counts']['removed'])
        self.assertEqual(controls['resident']['trials'][0]['true']['counts']['removed'], [0, 0, 0])
        self.assertEqual(controls['called']['trials'][0]['true']['counts']['removed'], [1, 0, 1])

    def test_absence_and_zero_cannot_be_substituted(self):
        for mode, counts in (('discarded', [0, 0, 0]), ('resident', None), ('called', [0, 0, 0])):
            data = copy.deepcopy(self.data)
            data['controls'][mode]['trials'][0]['true']['counts']['removed'] = counts
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, 'absent, zero or evaluated'):
                self.check(data)

    def test_compiler_tools_inputs_flags_and_claims_are_bound(self):
        mutations = [('compiler', 'another compiler'), ('stable_compiler', 'rustc unknown'),
                     ('flags', []), ('instrumentation', []), ('inputs', {}),
                     ('llvm_cov_sha256', '0'*64), ('llvm_readobj_sha256', '0'*64),
                     ('llvm_profdata_sha256', '0'*64), ('review_status', 'approved'),
                     ('scope_status', 'exclude every counterless function'),
                     ('release_denominator', 0), ('release_coverage_percent', 100)]
        for field, value in mutations:
            data = copy.deepcopy(self.data)
            data[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'provenance or coverage'):
                self.check(data)

    def test_inlined_symbol_absence_does_not_remove_live_counters(self):
        for field, value in (('counter_blocks', []), ('code_symbol', True), ('coverage_cfgs', ['0x0'])):
            data = copy.deepcopy(self.data)
            data['controls']['called']['static']['functions']['inlined'][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(data)

    def test_missing_linker_removal_evidence_and_changed_configuration_fail(self):
        for field, value in (('discarded_project_sections', ['.text']), ('cfg', ['--cfg=call_unused'])):
            data = copy.deepcopy(self.data)
            data['controls']['discarded'][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(data)

    def test_source_occurrences_and_library_cfg_cannot_be_reassigned(self):
        for mutation in ('symbol', 'span', 'index', 'cfg'):
            data = copy.deepcopy(self.data)
            control = data['controls']['called']
            identity = control['identities']['retained']
            if mutation == 'symbol':
                identity['symbol'] = control['identities']['removed']['symbol']
            elif mutation == 'span':
                identity['span'] = control['identities']['removed']['span']
            elif mutation == 'index':
                identity['branch_index'] = True
            else:
                control['static']['functions']['retained']['coverage_cfgs'] = ['0x1234567890abcdef']
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_missing_trial_case_and_reused_profile_fail(self):
        for mutation in ('trial', 'case', 'profile'):
            data = copy.deepcopy(self.data)
            control = data['controls']['called']
            if mutation == 'trial':
                control['trials'].pop()
            elif mutation == 'case':
                control['trials'][1].pop('false')
            else:
                control['trials'][1]['true']['profile_sha256'] = data['controls']['discarded']['trials'][0]['true']['profile_sha256']
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_both_build_outcomes_and_boolean_counts_fail(self):
        for label in ('ordinary', 'outcome'):
            for field, value in (('exit', False), ('stdout', 'wrong\n'), ('stderr', 'error')):
                data = copy.deepcopy(self.data)
                data['controls']['called']['trials'][1]['false'][label][field] = value
                with self.subTest(label=label, field=field), self.assertRaises(ValueError):
                    self.check(data)
        data = copy.deepcopy(self.data)
        data['controls']['called']['trials'][1]['false']['counts']['inlined'] = [False, True, True]
        with self.assertRaisesRegex(ValueError, 'absent, zero or evaluated'):
            self.check(data)

    def test_daemon_function_set_layout_and_binary_are_bound(self):
        for mutation in ('function', 'layout', 'binary', 'alias'):
            data = copy.deepcopy(self.data)
            daemon = data['daemon']
            if mutation == 'function':
                daemon['static']['functions'].pop(next(iter(daemon['static']['functions'])))
            elif mutation == 'layout':
                daemon['static']['counters'] += 1
            elif mutation == 'binary':
                daemon['binary_sha256'] = '0'*64
            else:
                rows = [row for row in daemon['static']['functions'].values() if row['counter_blocks']]
                rows[1]['counter_blocks'] = rows[0]['counter_blocks']
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)


class LinkDiagnosticElfControls(unittest.TestCase):
    def probe(self, *, starts=(0, 16), size=32, cfg=1, symtab=True, truncated=False):
        name = 'synthetic_inline'
        ref = int.from_bytes(md5(name.encode(), usedforsecurity=False).digest()[:8], 'little')
        mappings = b''
        for hash_value in (0, 1):
            record = FUNCTION.pack(ref, 1, hash_value, 0)+b'\0'
            mappings += record+b'\0'*(-len(record) % 8)
        if truncated:
            mappings = mappings[:-8]
        records = b''.join(PROFILE.pack(ref, cfg, 1000+first-index*PROFILE.size, 2)
                           for index, first in enumerate(starts))
        obj = [{'Sections': [{'Section': {'Name': {'Name': '.symtab' if symtab else '.text'}}}],
                'Symbols': []}]
        result = SimpleNamespace(stderr=b'', stdout=json.dumps(obj).encode())
        with patch('s03_link_diagnostics.extract', return_value=((0, mappings), (1000, records), (2000, bytes(size)))), \
             patch('s03_link_diagnostics.subprocess.run', return_value=result):
            return inspect('synthetic', 'reader', [name])

    def test_zero_hash_and_active_map_can_coexist_without_code_symbol(self):
        data = self.probe()
        validate_static(data)
        row = data['functions']['synthetic_inline']
        self.assertEqual(row['coverage_cfgs'], ['0x0000000000000000', '0x0000000000000001'])
        self.assertFalse(row['code_symbol'])
        self.assertEqual(row['counter_blocks'], [[0, 2], [2, 2]])

    def test_counter_alias_gap_and_unclaimed_tail_fail(self):
        for arguments in (dict(starts=(0, 8)), dict(starts=(0, 24), size=40), dict(size=40)):
            with self.subTest(arguments=arguments), self.assertRaisesRegex(ValueError, 'overlap or have gaps|fully reconciled'):
                self.probe(**arguments)

    def test_changed_cfg_missing_symbols_and_truncated_mapping_fail(self):
        for arguments in (dict(cfg=2), dict(symtab=False), dict(truncated=True)):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                self.probe(**arguments)
