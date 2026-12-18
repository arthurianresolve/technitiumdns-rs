"""Offline checks for the reviewed, synthetic stale-referral observation."""

import copy
import json
import unittest

from compare_resolver_stale_referral import ROOT, validate_reference


class StaleReferralReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s05'
        cls.input_bytes = (evidence / 'resolver-stale-referral-inputs.json').read_bytes()
        cls.inputs = json.loads(cls.input_bytes)
        cls.reference = json.loads((evidence / 'resolver-stale-referral-reference.json').read_bytes())

    def test_reviewed_reference(self):
        validate_reference(self.reference, self.inputs, self.input_bytes)

    def test_changed_observation_or_provenance_is_rejected(self):
        for path, value in (
            (('trial', 'first', 'rcode'), 2),
            (('trial', 'after_first', 'records'), self.reference['trial']['expired']['records']),
            (('trial', 'peer_queries'), 1),
            (('trial', 'peer_queries_in_quiet_window'), 1),
            (('provenance', 'runner_sha256'), '0' * 63),
            (('provenance', 'assemblies', 0, 'identity'), 'DnsServerCore, Version=0.0.0.0'),
            (('provenance', 'source_sha256', 'tools/reference/ResolverReply/Program.cs'), '0' * 64),
            (('input_sha256',), '0' * 64),
        ):
            with self.subTest(path=path):
                changed = copy.deepcopy(self.reference)
                target = changed
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                with self.assertRaises(ValueError):
                    validate_reference(changed, self.inputs, self.input_bytes)


if __name__ == '__main__':
    unittest.main()
