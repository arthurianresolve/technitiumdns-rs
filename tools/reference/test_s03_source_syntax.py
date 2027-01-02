"""Reject source-census loss, false byte positions and premature scope claims."""

import copy
import json
from pathlib import Path
import shlex
import unittest

from s03_source_syntax import DECISIONS, Source, check_detail, check_tree, dep_info_sources, validate
from archived_s03_fixture import archived_root


ROOT = archived_root()


def read(name):
    return json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())


class SourceSyntaxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base, cls.release, cls.data = read('map'), read('release-inventory'), read('source-syntax')

    def check(self, data):
        return validate(ROOT, self.base, self.release, data)

    def test_all_project_sources_remain_visible_without_a_coverage_denominator(self):
        totals = self.check(self.data)
        self.assertEqual(totals['files'], 157)
        self.assertEqual(totals['records'], 21357)
        self.assertEqual(totals['by_kind']['function'], 2010)
        self.assertEqual(totals['by_kind']['function_body'], 2008)
        self.assertEqual(totals['by_kind']['repeat_region'], 936)
        self.assertEqual(totals['by_kind']['condition_pattern'], 536)
        self.assertEqual(len(self.data['retained_compiler_inputs']), 70)
        self.assertIsNone(self.data['release_critical_denominator'])
        self.assertIsNone(self.data['release_coverage_percent'])
        self.assertNotIn('pairs', self.data)

    def test_a_retained_input_without_a_file_export_still_has_syntax_records(self):
        path = 'crates/tdns-wire/src/private_rdata.rs'
        self.assertIn(path, self.data['retained_compiler_inputs'])
        self.assertIsNone(self.data['files'][path]['llvm_file_records'])
        self.assertTrue(self.data['files'][path]['records'])

    def test_missing_files_or_a_changed_source_hash_are_rejected(self):
        for mutation in ('omit', 'hash', 'record-hash'):
            data = copy.deepcopy(self.data)
            path = next(path for path, file in data['files'].items() if file['records'])
            if mutation == 'omit':
                data['files'].pop(path)
            elif mutation == 'hash':
                data['files'][path]['source_sha256'] = '0' * 64
            else:
                data['files'][path]['records'][0]['source_sha256'] = '0' * 64
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_unknown_duplicate_and_reassigned_occurrences_are_rejected(self):
        for mutation in ('unknown', 'duplicate', 'identity', 'position'):
            data = copy.deepcopy(self.data)
            file = next(file for file in data['files'].values() if file['records'])
            row = file['records'][0]
            if mutation == 'unknown':
                row['kind'] = 'covered'
            elif mutation == 'duplicate':
                file['records'].insert(0, copy.deepcopy(row))
            elif mutation == 'identity':
                row['id'] += '-another'
            else:
                row['location']['span'][1] += 1
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_opaque_constructs_cannot_gain_supported_status(self):
        for kind in ('macro', 'attribute', 'closure', 'conditional_method', 'condition_pattern',
                     'function_body', 'repeat_region'):
            row = next(row for file in self.data['files'].values() for row in file['records'] if row['kind'] == kind)
            detail = dict(row['detail'], support='fully measured')
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'resolved support'):
                check_detail(kind, detail)

    def test_boolean_child_order_and_root_spans_remain_exact(self):
        path, row = next((path, row) for path, file in self.data['files'].items() for row in file['records']
                         if row['kind'] in DECISIONS and row['detail']['node']['op'] == 'and')
        source = Source((ROOT / path).read_bytes())
        tree = copy.deepcopy(row['detail'])
        tree['node']['children'].reverse()
        with self.assertRaisesRegex(ValueError, 'operand order'):
            check_tree(source, tree)
        tree = copy.deepcopy(row['detail'])
        tree['node']['children'] = []
        with self.assertRaisesRegex(ValueError, 'arity'):
            check_tree(source, tree)

    def test_utf8_positions_use_bytes_and_reject_character_splits_and_boolean_numbers(self):
        source = Source('éx\r\ny'.encode())
        self.assertEqual(source.location(dict(bytes=[2, 3], span=[1, 3, 1, 4])), (2, 3))
        for value in (dict(bytes=[1, 3], span=[1, 2, 1, 4]), dict(bytes=[True, 3], span=[1, 2, 1, 4]),
                      dict(bytes=[2, 3], span=[1, 2, 1, 3]), dict(bytes=[2, 3], span=[1, True, 1, 4])):
            with self.subTest(value=value), self.assertRaises(ValueError):
                source.location(value)
        self.assertEqual(source.location(dict(bytes=[5, 6], span=[2, 1, 2, 2])), (5, 6))

    def test_pattern_nodes_do_not_inherit_their_enclosing_boolean_measurement(self):
        source = Source(b'let Some(x) = value')
        tree = dict(location=dict(bytes=[0, 19], span=[1, 1, 1, 20]),
                    node=dict(op='pattern', support='pattern observation requires qualification'))
        check_tree(source, tree)
        tree['node']['support'] = 'covered'
        with self.assertRaisesRegex(ValueError, 'cannot claim observer'):
            check_tree(source, tree)

    def test_the_retained_compiler_list_cannot_omit_emitted_files_or_add_unknown_sources(self):
        for mutation in ('omit', 'extra', 'duplicate'):
            data = copy.deepcopy(self.data)
            if mutation == 'omit':
                data['retained_compiler_inputs'].remove(next(iter(self.release['files'])))
            elif mutation == 'extra':
                data['retained_compiler_inputs'].append('crates/not-a-source.rs')
                data['retained_compiler_inputs'].sort()
            else:
                data['retained_compiler_inputs'].append(data['retained_compiler_inputs'][0])
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'compiler input boundary'):
                self.check(data)

    def test_dep_info_target_escaping_and_duplicate_inputs_are_checked(self):
        root = Path('/work/source tree')
        binary = root / '.reference/tdnsd'
        path = root / 'crates/one.rs'
        text = f'{shlex.quote(str(binary))}: {shlex.quote(str(path))}\n'
        self.assertEqual(dep_info_sources(root, binary, text), ['crates/one.rs'])
        for changed in (text.replace('tdnsd', 'another'), text.strip() + ' ' + shlex.quote(str(path)), 'missing delimiter'):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                dep_info_sources(root, binary, changed)

    def test_downloaded_dep_info_requires_the_known_build_layout_and_source_root(self):
        root = Path('/local/checkout')
        captured_root = Path('/home/runner/work/technitiumdns-rs/technitiumdns-rs')
        binary = root / '.reference/s03-inventory-retained/target/release/tdnsd'
        captured_binary = captured_root / '.reference/s03-inventory/target/release/tdnsd'
        source = captured_root / 'crates/one.rs'
        text = f'{captured_binary}: {source}\n'
        self.assertEqual(
            dep_info_sources(root, binary, text, allow_relocated_artifact=True),
            ['crates/one.rs'],
        )
        escaping = f'{captured_binary}: {captured_root}/crates/../outside.rs\n'
        with self.assertRaisesRegex(ValueError, 'escapes checkout'):
            dep_info_sources(root, binary, escaping, allow_relocated_artifact=True)
        changed_target = text.replace('s03-inventory', 'other-build')
        with self.assertRaisesRegex(ValueError, 'build layout differs'):
            dep_info_sources(root, binary, changed_target, allow_relocated_artifact=True)
        outside_reference = root / 'replay/target/release/tdnsd'
        with self.assertRaisesRegex(ValueError, 'build layout differs'):
            dep_info_sources(root, outside_reference, text, allow_relocated_artifact=True)

    def test_changed_tool_inputs_and_premature_acceptance_are_rejected(self):
        for key, value in (('review_status', 'approved'), ('scope_status', 'complete'),
                           ('measurement_status', 'covered'), ('dep_info_status', 'proven build exclusion'),
                           ('release_critical_denominator', 0), ('release_coverage_percent', 100)):
            data = copy.deepcopy(self.data)
            data[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'inputs or claim differ'):
                self.check(data)
        data = copy.deepcopy(self.data)
        data['inputs'][next(iter(data['inputs']))] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'inputs or claim differ'):
            self.check(data)

    def test_missing_syntax_or_changed_statistics_fail_the_reconciliation(self):
        for mutation in ('record', 'statistics'):
            data = copy.deepcopy(self.data)
            if mutation == 'record':
                next(file for file in data['files'].values() if file['records'])['records'].pop()
            else:
                data['totals']['files'] = True
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'totals differ'):
                self.check(data)

    def test_function_bodies_require_their_own_signature_and_boolean_async_flag(self):
        for mutation in ('signature', 'name', 'async-number'):
            data = copy.deepcopy(self.data)
            rows = data['files']['crates/tdns-wire/src/datagram.rs']['records']
            body = next(row for row in rows if row['kind'] == 'function_body')
            if mutation == 'signature':
                body['detail']['signature'] = next(row['location'] for row in rows
                                                  if row['kind'] == 'function'
                                                  and row['detail']['name'] != body['detail']['name'])
            elif mutation == 'name':
                body['detail']['name'] = 'another_function'
            else:
                body['detail']['asynchronous'] = 1
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'function body'):
                self.check(data)
