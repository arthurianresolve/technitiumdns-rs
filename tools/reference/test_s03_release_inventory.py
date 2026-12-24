"""Reject omitted release files, aliased branches and unsupported coverage claims."""

import copy
import csv
from io import StringIO
import json
import unittest

from s03_release_inventory import FILE_TABLE, FIELDS, MAPS, file_census, parse_file_census, validate
from archived_s03_fixture import archived_root


ROOT = archived_root()


def read(name):
    return json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())


class ReleaseInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.maps = [read(name) for name in MAPS]
        cls.base, cls.audit, cls.linked = cls.maps[0], read('scopes'), read('linked')
        cls.data = read('release-inventory')
        cls.table = (ROOT / FILE_TABLE).read_text()

    def check(self, data):
        return validate(ROOT, self.base, self.audit, self.maps, self.linked, data)

    def mutate_table(self, mutation):
        rows = list(csv.DictReader(StringIO(self.table), delimiter='\t'))
        mutation(rows)
        text = StringIO()
        writer = csv.DictWriter(text, fieldnames=FIELDS, delimiter='\t', lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
        return text.getvalue()

    def test_entire_project_partition_reconciles_without_coverage_credit(self):
        totals = self.check(self.data)
        self.assertEqual(totals, dict(project_source_files=157, emitted_project_files=65,
                                    project_files_not_exported=92, emitted_files_without_branches=2,
                                    source_spans=2108, file_records=3003, compiled_slots=2651,
                                    symbols=669, folded_records=352, slots_without_linked_records=341,
                                    added_source_spans=1141, added_compiled_slots=1382,
                                    added_file_records=1559, added_folded_records=177,
                                    emitted_vendor_files=113, vendor_file_records=2164))
        self.assertIsNone(self.data['release_critical_denominator'])
        self.assertIsNone(self.data['release_coverage_percent'])
        self.assertNotIn('profiles', self.data)
        self.assertNotIn('pairs', self.data)

    def test_no_exported_file_record_is_distinct_from_an_emitted_zero_branch_file(self):
        census = file_census(ROOT, self.base['commit'])
        self.assertEqual(sum(value is None for value in census.values()), 92)
        zeroes = {path for path, spans in self.data['files'].items() if not spans}
        self.assertEqual(zeroes, {'crates/tdns-wire/src/ttl.rs', 'crates/tdnsd/src/blocking/advanced.rs'})
        self.assertTrue(all(census[path] == 0 for path in zeroes))
        self.assertIsNone(census['crates/tdns-testkit/src/lib.rs'])

    def test_an_emitted_project_or_vendor_file_cannot_disappear(self):
        for field in ('files', 'vendor_files'):
            data = copy.deepcopy(self.data)
            data[field].pop(next(iter(data[field])))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'file boundary differs'):
                self.check(data)
        data = copy.deepcopy(self.data)
        data['files'].pop('crates/tdns-wire/src/ttl.rs')
        with self.assertRaisesRegex(ValueError, 'file boundary differs'):
            self.check(data)

    def test_the_source_file_census_cannot_omit_or_duplicate_project_files(self):
        for mutation in (lambda rows: rows.pop(0), lambda rows: rows.append(dict(rows[0])),
                         lambda rows: rows.reverse()):
            with self.assertRaises(ValueError):
                parse_file_census(ROOT, self.base['commit'], self.mutate_table(mutation))

    def test_file_census_rejects_stale_unknown_and_noncanonical_counts(self):
        for field, value in (('path', '../outside.rs'), ('path', 'crates/unknown.rs'),
                             ('source_sha256', '0' * 64), ('llvm_file_records', '-1'),
                             ('llvm_file_records', 'true'), ('llvm_file_records', '00'),
                             ('llvm_file_records', ''), ('llvm_file_records', 'excluded')):
            text = self.mutate_table(lambda rows: rows[0].update({field: value}))
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                parse_file_census(ROOT, self.base['commit'], text)

    def test_the_file_census_is_bound_to_the_structural_report(self):
        data = copy.deepcopy(self.data)
        data['inputs'][FILE_TABLE] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'inputs or claim differ'):
            self.check(data)

    def test_missing_repeated_or_moved_added_spans_fail_reconciliation(self):
        for mutation in ('omit', 'repeat', 'line', 'count', 'boolean'):
            data = copy.deepcopy(self.data)
            if mutation == 'omit':
                data['sites'].pop()
            elif mutation == 'repeat':
                data['sites'].append(copy.deepcopy(data['sites'][0]))
            else:
                key = 'line' if mutation == 'line' else 'file_records'
                data['sites'][0][key] = True if mutation == 'boolean' else data['sites'][0][key] + 1
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'added span|added file'):
                self.check(data)

    def test_file_record_coordinates_and_multiplicity_must_match_source_and_census(self):
        for mutation in ('boolean', 'count', 'end', 'duplicate', 'prior'):
            data = copy.deepcopy(self.data)
            path = next(path for path, spans in data['files'].items() if spans)
            span = data['files'][path][0]
            if mutation == 'boolean':
                span[4] = True
            elif mutation == 'count':
                span[4] += 1
            elif mutation == 'end':
                span[2] = 10**9
            elif mutation == 'duplicate':
                data['files'][path].append(list(span))
            else:
                path = next(iter(self.audit['source_sha256']))
                data['files'][path][0][1] += 1
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_compiled_copies_cannot_be_duplicated_or_replaced_with_prior_slots(self):
        for mutation in ('prior', 'duplicate', 'index'):
            data = copy.deepcopy(self.data)
            occurrence = next(site for site in data['sites'] if site['occurrences'])['occurrences'][0]
            if mutation == 'prior':
                prior = self.base['sites'][0]['occurrences'][0]
                occurrence.update({key: prior[key] for key in ('compiled_occurrence', 'branch_index')})
            elif mutation == 'duplicate':
                site = next(site for site in data['sites'] if len(site['occurrences']) > 1)
                site['occurrences'][1] = dict(site['occurrences'][0])
            else:
                occurrence['branch_index'] = 10**9
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_live_symbols_cannot_be_relabelled_as_folds(self):
        data = copy.deepcopy(self.data)
        site = next(site for site in data['sites'] if site['folded'])
        site['folded'][0] = self.base['sites'][0]['occurrences'][0]['compiled_occurrence']
        site['folded'].sort()
        with self.assertRaisesRegex(ValueError, 'live symbol called folded'):
            self.check(data)

    def test_ordered_function_mapping_rejects_changed_hashes_counts_or_missing_functions(self):
        for mutation in ('hash', 'count', 'range', 'omit'):
            data = copy.deepcopy(self.data)
            name, record = next(iter(data['functions'].items()))
            if mutation == 'hash':
                record['mapping_sha256'] = '0' * 64
            elif mutation == 'count':
                record['project_branch_records'] = True
            elif mutation == 'range':
                record['exported_branch_records'] = 0
            else:
                data['functions'].pop(name)
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'function inventory|function mapping'):
                self.check(data)

    def test_linked_names_ranges_and_prior_identities_cannot_change(self):
        for mutation in ('omit', 'bounds', 'overlap', 'prior'):
            data = copy.deepcopy(self.data)
            symbols = data['linked']['symbols']
            if mutation == 'omit':
                symbols.pop(next(iter(symbols)))
            elif mutation == 'bounds':
                next(row for row in symbols.values() if row['blocks'])['blocks'][0][0] = data['linked']['counters']
            elif mutation == 'overlap':
                rows = [row for ref, row in symbols.items() if row['blocks'] and ref not in self.linked['symbols']
                        and ref not in self.maps[1]['linked']['symbols'] and ref not in self.maps[2]['linked']['symbols']]
                rows[1]['blocks'][0] = list(rows[0]['blocks'][0])
            else:
                ref = next(iter(self.linked['symbols']))
                symbols[ref]['cfg'] = '0x0000000000000001'
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_inventory_and_vendor_boundary_review_cannot_grant_acceptance_or_denominators(self):
        for key, value in (('review_status', 'approved'), ('measurement_status', 'measured zero'),
                           ('classification_status', 'complete'), ('vendor_status', 'excluded'),
                           ('release_critical_denominator', 0), ('release_coverage_percent', 100),
                           ('binary_sha256', '0' * 64)):
            data = copy.deepcopy(self.data)
            data[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'inputs or claim differ'):
                self.check(data)

    def test_the_pinned_runtime_and_numeric_totals_remain_exact(self):
        data = copy.deepcopy(self.data)
        data['source_snapshot']['objects']['vendor'] = '0' * 40
        with self.assertRaisesRegex(ValueError, 'snapshot differs'):
            self.check(data)
        data = copy.deepcopy(self.data)
        data['totals']['emitted_files_without_branches'] = True
        with self.assertRaisesRegex(ValueError, 'totals differ'):
            self.check(data)
