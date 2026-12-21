import json
import unittest
from unittest.mock import patch

from check_mtl_forks import ROOT, check_trials


class MtlForkEvidenceTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / 'evidence/s05/pq-dnssec-mtl-forks-5dc1b6f.json'
        self.trials = json.loads(path.read_bytes())['trials']

    def test_sigtag_full_fallback_and_condensed_match(self):
        authority = self.trials[0]['authority']
        for tag in ('empty', 'other', 'matching'):
            wrong = authority['full' if tag == 'matching' else 'condensed']
            with self.subTest(tag=tag), patch.dict(authority['returned'], {tag: wrong}):
                with self.assertRaisesRegex(ValueError, 'SigTag form'):
                    check_trials(self.trials)

    def test_truncated_udp_requires_complete_tcp(self):
        for transport, tc in [('udp', False), ('tcp', True)]:
            with self.subTest(transport=transport), patch.dict(self.trials[0]['authority'][transport], tc=tc):
                with self.assertRaisesRegex(ValueError, 'authoritative truncation'):
                    check_trials(self.trials)

    def test_repeated_process(self):
        self.trials[1]['pids'][1] = self.trials[0]['pids'][1]
        with self.assertRaisesRegex(ValueError, 'reused peer or resolver process'):
            check_trials(self.trials)

    def test_altered_data_cannot_authenticate(self):
        for trial in self.trials:
            if trial['altered']:
                with self.subTest(client=trial['client']), patch.dict(trial['replies'][0], ad=True):
                    with self.assertRaisesRegex(ValueError, 'client validation'):
                        check_trials(self.trials)

    def test_denial_forms_and_repeated_ladder_charge(self):
        for trial in self.trials[::4]:
            denial = trial['replies'][3]
            for field, value in [('proofs', list(reversed(denial['proofs']))),
                                 ('repeated_ladder_bytes', denial['repeated_ladder_bytes'] + 1)]:
                with self.subTest(client=trial['client'], field=field), patch.dict(denial, {field: value}):
                    with self.assertRaisesRegex(ValueError, 'proof encoding'):
                        check_trials(self.trials)

    def test_downstream_controls(self):
        path = ROOT / 'evidence/s05/pq-dnssec-mtl-forks-72ac421.json'
        trials = json.loads(path.read_bytes())['trials']
        rust = trials[0]
        good, bad = rust['downstream']
        for target, changes, reason in [
            (rust['denial_udp'], {'proofs': [[47, 'full']]}, 'truncated denial'),
            (good, {'pid': rust['pids'][1]}, 'process identity'),
            (bad, {'wrong_anchor': False}, 'wrong downstream anchor'),
            (bad['replies'][0], {'ad': True}, 'downstream validation'),
            (good['replies'][0], {'rcode': 2}, 'downstream validation'),
            (rust['replies'][3], {'repeated_ladder_bytes': 2524}, 'proof encoding'),
        ]:
            with self.subTest(changes=changes), patch.dict(target, changes):
                with self.assertRaisesRegex(ValueError, reason):
                    check_trials(trials, compact=True)
