"""Controls for source-class privacy, cap provenance and shared-campaign coverage."""

import copy
import json
import unittest

from runtime_test_fixture import verify_routes
from special_source_cap_case import load_spec, workload
from verify_special_source_cap import (FOLDER, compare_parents, validate, validate_cache, validate_original_cache,
                                        validate_queries, validate_replies, verify)


class SpecialSourceCapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records={role:json.loads((FOLDER/f'{role}-default.json').read_bytes()) for role in ('original','stock','observer')}
        cls.legacy=json.loads((FOLDER/'original-legacy.json').read_bytes())

    def row(self,role='observer',kind='zero-net-v4',validating=True):
        return copy.deepcopy(next(r for r in self.records[role]['results'] if r['transport']=='udp' and r['kind']==kind and
                                  r['validating'] is validating and r['repeat']=='a'))

    def spec(self,row):
        return workload(load_spec(),row['family'],row['kind'])

    def test_complete_combined_matrix_and_both_independent_original_parents(self):
        self.assertEqual(verify(require_current=False),4036)
        self.assertEqual(verify_routes(verify), 4036)
        self.assertEqual(compare_parents(self.legacy)['compared_client_replies'],10)

    def test_legacy_client_bytes_and_disjoint_cache_records_are_not_regenerated(self):
        for change in (lambda r:r['results'][0]['replies'][2].update(reply_sha256='0'*64),
                       lambda r:r['results'][0]['retained'][-1].pop(),
                       lambda r:r['results'].pop()):
            with self.subTest(change=change),self.assertRaises(ValueError):
                record=copy.deepcopy(self.legacy);change(record);compare_parents(record)

    def test_full_width_original_scope_text_normalizes_without_erasing_identity(self):
        row=self.row('original')
        for records in row['retained']:
            for record in records:
                if record['type']=='A' and record['scope'] is not None and '/' not in record['scope']:
                    record['scope']+='/32'
        validate_original_cache(row,self.spec(row))
        row['retained'][0][0]['scope']='0.1.2.0/24'
        with self.assertRaises(ValueError):validate_original_cache(row,self.spec(row))

    def test_suppressed_sources_and_positive_boundary_controls_are_distinct(self):
        for kind in ('zero-net-v4','anycast-exceptions-v4','reserved-v4','teredo-v6','linklocal-v6'):
            with self.subTest(kind=kind),self.assertRaises(ValueError):
                row=self.row('stock',kind)
                row['queries'][0]['ecs']=dict(address='8.8.8.31',source=32,scope=0)
                validate_queries(row,self.spec(row),'stock')
        for kind in ('cgn-boundary-control','public-v6-control','six-to-four-v6'):
            with self.subTest(kind=kind),self.assertRaises(ValueError):
                row=self.row('stock',kind);row['queries'][0]['ecs']=None
                validate_queries(row,self.spec(row),'stock')

    def test_original_and_native_capped_echoes_preserve_separate_source_and_report(self):
        for role in ('original','stock'):
            for kind in ('cap-v4','cap-v6'):
                with self.subTest(role=role,kind=kind),self.assertRaises(ValueError):
                    row=self.row(role,kind)
                    row['replies'][1]['ecs']['scope']=0
                    validate_replies(row,self.spec(row),role)
        row=self.row('stock','cap-v6');row['replies'][0]['ecs']['source']=56
        with self.assertRaises(ValueError):validate_replies(row,self.spec(row),'stock')

    def test_no_client_ecs_means_no_public_echo_and_suppression_changes_answer_reuse(self):
        for change in (lambda r:r['replies'][2]['answers'][0].update(address='192.0.2.85'),
                       lambda r:r['replies'][1].update(ecs=dict(address='0.0.0.0',source=0,scope=0)),
                       lambda r:r['replies'][1].update(ad=1),
                       lambda r:r['replies'][2].update(peer_queries=17)):
            with self.subTest(change=change),self.assertRaises(ValueError):
                row=self.row('stock');change(row);validate_replies(row,self.spec(row),'stock')

    def test_actual_global_scoped_and_cap_cache_selections_and_charges_are_bound(self):
        for kind in ('zero-net-v4','public-v6-control','cap-v6'):
            for change in (lambda r:r['snapshots'][1]['entries'][0].update(selected=False),
                           lambda r:r['snapshots'][1].update(bytes=0),
                           lambda r:r['snapshots'][1]['entries'][0].update(answer_scope='Some(Reported(0))'),
                           lambda r:r['snapshots'][1].update(flight_count=1)):
                with self.subTest(kind=kind,change=change),self.assertRaises(ValueError):
                    row=self.row('observer',kind);change(row);validate_cache(row,self.spec(row),'default')

    def test_profiles_source_namespace_and_live_route_controls_are_complete(self):
        for change in (lambda r:r['results'].pop(),
                       lambda r:r['source_sha256'].pop(next(iter(r['source_sha256']))),
                       lambda r:r['results'][0].update(namespace=r['results'][0]['outer_namespace']),
                       lambda r:r['results'][0]['authority'].update(peer_queries=1)):
            with self.subTest(change=change),self.assertRaises(ValueError):
                record=copy.deepcopy(self.records['stock']);change(record);validate(record,'stock','default', require_current=False)


if __name__=='__main__':unittest.main()
