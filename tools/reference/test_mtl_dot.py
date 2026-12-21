import json
import unittest
from unittest.mock import patch

from check_mtl_dot import ROOT, check_queries, check_replies, verify


class MtlDotEvidenceTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / 'evidence/s05/pq-dnssec-mtl-dot-50d220c.json'
        self.record = json.loads(path.read_bytes())
        self.observed = next(t for t in self.record['trials'] if t['observed'])

    def test_dnssec_disposition_and_signed_proof(self):
        denial = self.observed['replies'][2]
        bogus = next(t for t in self.record['trials'] if t['scenario'] == 'bad_ds')
        for row, target, changes in [
            (self.observed, denial, dict(ad=False)),
            (self.observed, denial['signatures'][0], dict(path_sha256='0' * 64)),
            (bogus, bogus['replies'][0], dict(rcode=0, ad=True, ede=[])),
            (self.observed, self.observed['replies'][1]['ecs'], dict(source=24)),
        ]:
            with self.subTest(fields=list(changes)), patch.dict(target, changes):
                with self.assertRaises(ValueError):
                    check_replies(row)

    def test_authority_observer_attribution_and_cache(self):
        cold, _, denial, warm = self.observed['queries']
        key = next(q for q in cold if q['kind'] == 48)
        leaf = cold[0]
        for target, changes in [
            (key, dict(ecs=leaf['ecs'])), (leaf['ecs'], dict(source=32)),
            (leaf, dict(source='::1')), (key, dict(port=0)),
        ]:
            with self.subTest(fields=list(changes)), patch.dict(target, changes):
                with self.assertRaises(ValueError):
                    check_queries(self.observed)
        with patch.dict(self.observed, queries=[cold, [leaf], denial, warm]):
            with self.assertRaisesRegex(ValueError, 'warm cache read'):
                check_queries(self.observed)

    def test_capture_requires_independent_processes_and_complete_observation(self):
        row = self.observed
        bins = self.record['binary_sha256']
        for target, changes, message in [
            (row, dict(namespace=row['outer']), 'trial identity'),
            (row, dict(pids=[row['pids'][0]] * 2), 'reused trial process'),
            (row, dict(queries=row['queries'][:-1]), 'zip'),
            (bins, dict(observer=bins['stock']), 'provenance'),
        ]:
            with self.subTest(fields=list(changes)), patch.dict(target, changes):
                with self.assertRaisesRegex(ValueError, message):
                    verify(self.record, require_current=False)

    def test_observer_repeats_must_agree_on_cold_chain_order(self):
        repeat = self.record['trials'][3]
        cold = repeat['queries'][0]
        cold[1], cold[2] = cold[2], cold[1]
        with self.assertRaisesRegex(ValueError, 'query order'):
            verify(self.record, require_current=False)
