"""Reject omitted shared spans, transferred slots and invented acceptance."""

import json
import unittest

from s03_shared_review import validate
from archived_s03_fixture import archived_root


ROOT = archived_root()


def read(name):
    return json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())


class SharedInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base, cls.audit, cls.transport, cls.linked = (read(name) for name in ('map', 'scopes', 'transport-extensions', 'linked'))

    def check(self, data):
        return validate(ROOT, self.base, self.audit, self.transport, self.linked, data)

    def test_inventory_is_complete_without_coverage_or_exclusion_credit(self):
        data = read('shared-inventory')
        totals = self.check(data)
        self.assertEqual(totals['source_spans'], 670)
        self.assertEqual(totals['compiled_slots'], 772)
        self.assertEqual(totals['folded_records'], 51)
        self.assertEqual(totals['unattributed_file_records'], 0)
        self.assertEqual(totals['proposed critical'], 667)
        self.assertEqual(totals['proposed noncritical'], 3)
        self.assertEqual(totals.get('pending source review', 0), 0)
        self.assertEqual(totals['slots_without_linked_records'], 92)
        self.assertEqual(data['measurement_status'], 'not replayed; no coverage credit')
        self.assertNotIn('profiles', data)

    def test_every_exported_span_and_file_record_must_remain_visible(self):
        for mutation in ('omit', 'end', 'count', 'boolean', 'statistics', 'residual', 'source'):
            data = read('shared-inventory')
            site = data['sites'][0]
            if mutation == 'omit':
                data['sites'].pop()
            elif mutation == 'end':
                site['end_column'] += 1
            elif mutation == 'count':
                site['file_records'] += 1
            elif mutation == 'boolean':
                next(s for s in data['sites'] if s['file_records'] == 1)['file_records'] = True
            elif mutation == 'statistics':
                data['totals']['unattributed_file_records'] = False
            elif mutation == 'residual':
                site['unattributed_file_records'] = -1
            else:
                data['source_sha256'][site['path']] = '0' * 64
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_a_compiled_copy_cannot_be_credited_twice_or_called_folded(self):
        for mutation in ('primary', 'transport', 'folded'):
            data = read('shared-inventory')
            if mutation == 'folded':
                next(site for site in data['sites'] if site['folded'])['folded'][0] = self.base['sites'][0]['occurrences'][0]['compiled_occurrence']
            else:
                origin = self.base if mutation == 'primary' else self.transport
                first = origin['sites'][0]['occurrences'][0]
                data['sites'][0]['occurrences'][0].update({k: first[k] for k in ('compiled_occurrence', 'branch_index')})
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_source_dispositions_and_unsupported_construct_leads_are_not_acceptances(self):
        for mutation in ('accept', 'owner', 'marker', 'measurement'):
            data = read('shared-inventory')
            if mutation == 'accept':
                data['sites'][0]['source_review']['status'] = 'accepted'
            elif mutation == 'owner':
                data['sites'][0]['source_review']['owner'] = 'S04-ROUTE'
            elif mutation == 'marker':
                data['engine_source_review'].pop()
            else:
                data['measurement_status'] = 'measured zero'
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_linked_symbol_identity_and_counter_ranges_are_preserved(self):
        for mutation in ('missing', 'range', 'shared'):
            data = read('shared-inventory')
            symbols = data['linked']['symbols']
            if mutation == 'missing':
                symbols.pop(next(iter(symbols)))
            elif mutation == 'range':
                next(row for row in symbols.values() if row['blocks'])['blocks'][0][0] = data['linked']['counters']
            else:
                ref = next(ref for ref in symbols if ref in self.linked['symbols'])
                symbols[ref]['cfg'] = '0x0000000000000001'
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(data)

    def test_source_review_table_is_bound_transitively(self):
        data = read('shared-inventory')
        data['inputs']['evidence/s03/current/shared-source-review.tsv'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'inputs differ'):
            self.check(data)
