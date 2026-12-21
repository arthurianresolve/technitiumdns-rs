import json
import unittest
from unittest.mock import patch

from check_mtl_rollover import ROOT, check_run, verify
from reviewed_evidence import ARCHIVED_S05_RUNTIME


class MtlRolloverEvidenceTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / f'evidence/s05/pq-dnssec-mtl-rollover-{ARCHIVED_S05_RUNTIME[:7]}.json'
        self.record = json.loads(path.read_bytes())
        self.run = self.record['runs'][0]

    def test_denial_and_retired_guard_outcomes(self):
        active, retired = self.run['phases'][2:4]
        for target, changes in [
            (active['clients']['rust']['denial'], dict(rcode=2, ad=False, ede=[6])),
            (retired['clients']['rust']['guard'], dict(rcode=0, ad=True, ede=[])),
            (retired['clients']['rust']['keys'], dict(keys=active['clients']['rust']['keys']['keys'])),
            (retired['clients']['unbound']['denial'], dict(signatures=[
                sig for sig in retired['clients']['unbound']['denial']['signatures'] if sig['tag'] == 8124])),
        ]:
            with self.subTest(changes=changes), patch.dict(target, changes):
                with self.assertRaises(ValueError):
                    check_run(self.run, baseline=False)

    def test_proof_and_schedule(self):
        old, _, active, retired, _ = self.run['phases']
        sig = active['clients']['rust']['leaf']['signatures'][0]
        for target, changes in [
            (sig, dict(sid=old['clients']['rust']['leaf']['signatures'][0]['sid'])),
            (sig, dict(path_sha256='0' * 64)),
            (retired, dict(start_ns=active['finish_ns'] + 1)),
            (self.run, dict(phases=self.run['phases'][:-1])),
        ]:
            with self.subTest(fields=list(changes)), patch.dict(target, changes):
                with self.assertRaises(ValueError):
                    check_run(self.run, baseline=False)

    def test_retired_observer_path_and_unverified_rust_signature(self):
        clients = self.run['phases'][3]['clients']
        extra = next(sig for sig in clients['unbound']['denial']['signatures'] if sig['tag'] == 8124)
        with patch.dict(extra, path_sha256='0' * 64):
            with self.assertRaisesRegex(ValueError, 'signature differs'):
                check_run(self.run, baseline=False)

        rust = clients['rust']['denial']
        authority = clients['authority']['denial']
        with patch.dict(rust, signatures=authority['signatures']):
            with self.assertRaisesRegex(ValueError, 'unverified alternative'):
                check_run(self.run, baseline=False)

    def test_persistent_resolver_must_restart_between_trials(self):
        other = self.record['runs'][1]['pids']
        with patch.dict(other, daemon=self.run['pids']['daemon']):
            with self.assertRaisesRegex(ValueError, 'process reused'):
                verify(self.record, require_current=False)
