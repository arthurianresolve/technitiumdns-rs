import json
import unittest
from unittest.mock import patch

from check_powerdns_recursor import auth, check_trial


class PowerDnsRecursorTests(unittest.TestCase):
    def setUp(self):
        path = auth.ROOT / 'evidence/s05/pq-dnssec-powerdns-recursor-244aff0.json'
        trials = json.loads(path.read_bytes())['pairs']
        self.trial = next(pair[0] for pair in trials if pair[0]['scenario'] == 'online-nsec3')

    def test_terminal_denial_requires_ad_target_and_denial_proof(self):
        step = next(row for row in self.trial['rows']
                    if row['actor'] == 'ordinary' and row['step'] == 'missing-alias')
        response = step['response']
        for field, value in [('ad', False), ('cnames', []), ('proofs', [])]:
            with self.subTest(field=field), patch.dict(response, {field: value}):
                with self.assertRaises(ValueError):
                    check_trial(self.trial, before=False)

    def test_negative_repeat_requires_target_lookup_attributed_to_recursor(self):
        rows = self.trial['rows']
        index = next(i for i, row in enumerate(rows)
                     if row['actor'] == 'recursor' and row['step'] == 'missing-alias-warm')
        start = sum(rows[index - 1]['counts'].values())
        stop = sum(rows[index]['counts'].values())
        repeat = next(query for query in self.trial['queries'][start:stop] if query[3] == 'A')
        repeat[2] = auth.LEAF.rstrip('.')
        with self.assertRaisesRegex(ValueError, 'NSEC3 negative repeat'):
            check_trial(self.trial, before=False)
