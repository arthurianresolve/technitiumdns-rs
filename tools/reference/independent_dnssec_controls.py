"""Offline controls. Run with python -B tools/reference/independent_dnssec_controls.py."""
import unittest

from dns.exception import ValidationFailure

from independent_dnssec import A, DNSKEY, DS, LEAF, PARENT, chain, fixture, generate, verify


class IndependentDnssec(unittest.TestCase):
    now = 1_800_000_000

    def setUp(self):
        spec, _ = fixture('validation')
        self.anchor, self.cases = generate(spec, self.now)

    def test_only_parent_ds_changes(self):
        good = self.cases['signed']
        wrong = self.cases['wrong_delegation_key']
        self.assertEqual(good.keys(), wrong.keys())
        self.assertEqual([key for key in good if good[key] != wrong[key]], [(LEAF, DS)])
        for records, expected in ((good, 'secure'), (wrong, 'bogus')):
            verify(records[LEAF, A], LEAF, records, self.now)
            verify(records[LEAF, DS], PARENT, records, self.now)
            self.assertEqual(chain(records, None, self.now), 'unverified')
            self.assertEqual(chain(records, self.anchor, self.now), expected)

    def test_wrong_anchor_and_expired_chain_fail(self):
        records = self.cases['signed']
        with self.assertRaisesRegex(ValueError, 'untrusted synthetic root'):
            chain(records, records[LEAF, DNSKEY][0][0].key, self.now)
        with self.assertRaises(ValidationFailure):
            chain(records, self.anchor, self.now + 3601)

    def test_unsigned_leaf_requires_authenticated_absence(self):
        records = self.cases['insecure_delegation']
        self.assertEqual(chain(records, self.anchor, self.now), 'insecure')
        soa, soa_sig, nsec, _ = records[LEAF, DS]
        with self.assertRaises(ValidationFailure):
            chain(records | {(LEAF, DS): (soa, soa_sig, nsec, soa_sig)}, self.anchor, self.now)
        with self.assertRaisesRegex(ValueError, 'unexpected delegation'):
            chain(records | {(LEAF, DS): (soa, soa_sig)}, self.anchor, self.now)


if __name__ == '__main__':
    unittest.main()
