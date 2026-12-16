"""Controls for route attribution and the exact S06 referral exceptions."""
from copy import deepcopy
import unittest

import compare_native_routes as routes
import compare_referral as referral


class RouteControls(unittest.TestCase):
    def setUp(self):
        self.original = routes.verify()
        self.rows = [{k: v for k, v in row.items() if k not in ('app', 'dispatch', 'cached')}
                     for row in self.original['pairs']]
        routes.match(self.original, self.rows)

    def test_suppressed_change_with_identical_answer(self):
        before, after = [next(row for row in self.rows if row['id'] == ident) for ident in (44019, 44035)]
        self.assertEqual(before['reply_sha256'], after['reply_sha256'])
        self.assertNotEqual(before['peer'], after['peer'])
        after['peer'] = before['peer']
        with self.assertRaisesRegex(ValueError, '44035 native peer'):
            routes.match(self.original, self.rows)

    def test_swapped_rule_targets(self):
        left, right = self.rows[3:5]
        self.assertEqual((left['peer'], right['peer']), ('wildcard', 'exact'))
        left['peer'], right['peer'] = right['peer'], left['peer']
        with self.assertRaisesRegex(ValueError, '44005 native peer'):
            routes.match(self.original, self.rows)

    def test_missing_fallback(self):
        self.rows[0]['peer'] = None
        with self.assertRaisesRegex(ValueError, 'fallback'):
            routes.summarize(self.rows)

    def test_repeated_context(self):
        self.rows[-1] = self.rows[-2]
        with self.assertRaisesRegex(ValueError, 'duplicate decision'):
            routes.summarize(self.rows)

    def test_missing_context_cannot_be_credited(self):
        key = (None, 'udp', routes.EXACT)
        with self.assertRaisesRegex(ValueError, 'incomplete context'):
            routes.impact({key: None}, {key: self.rows[1]})

    def test_complete_replay_and_unknowns(self):
        group = {(r['client'], 'udp', r['name']): r for r in self.rows[1:9]}
        group[None, 'udp', routes.EXACT] = group[routes.CLIENTS[0], None, routes.EXACT] = None
        result = routes.impact(group, deepcopy(group))
        self.assertEqual((result['unchanged'], result['changed'], result['unknown']), (8, 0, 2))


class ReferralControls(unittest.TestCase):
    def setUp(self):
        self.original = referral.verify()
        self.rows = [deepcopy(referral.expected(row)) for row in self.original]
        referral.match(self.original, self.rows)

    def test_unreviewed_return_to_original(self):
        for ident in (*referral.DIRECT, *referral.REFUSED):
            index = ident - referral.FIRST
            drift = self.rows.copy()
            drift[index] = dict(drift[index], reply=self.original[index]['reply'], peers=self.original[index]['peers'])
            with self.assertRaisesRegex(ValueError, str(ident)):
                referral.match(self.original, drift)

    def test_refused_forwarder_still_contacted(self):
        self.rows[30]['peers'] = ['native']
        with self.assertRaisesRegex(ValueError, '46031'):
            referral.match(self.original, self.rows)

    def test_glue_lost(self):
        self.rows[12]['reply'][3].pop(0)
        with self.assertRaisesRegex(ValueError, '46013'):
            referral.match(self.original, self.rows)

    def test_missing_accepted_client_dispatch(self):
        self.original[12]['dispatch_ids'] = []
        with self.assertRaisesRegex(ValueError, '46013'):
            referral.validate(self.original)

    def test_warm_failure_despite_same_reply(self):
        self.original[13]['cache_before'] = None
        with self.assertRaisesRegex(ValueError, '46014'):
            referral.validate(self.original)
