"""Reject stale, ambiguous and prematurely approved source classifications."""

from collections import Counter
import csv
from io import StringIO
import json
import unittest

from s03_shared_review import REVIEW_FIELDS, REVIEW_TABLE, parse_source_review
from archived_s03_fixture import archived_root


ROOT = archived_root()


class SourceReviewTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.audit = json.loads((ROOT / 'evidence/s03/current/scopes.json').read_bytes())
        cls.text = (ROOT / REVIEW_TABLE).read_text()

    def mutate(self, change):
        rows = list(csv.DictReader(StringIO(self.text), delimiter='\t'))
        change(rows)
        result = StringIO()
        writer = csv.DictWriter(result, fieldnames=REVIEW_FIELDS, delimiter='\t', lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
        return result.getvalue()

    def check(self, text):
        return parse_source_review(ROOT, self.audit, text)

    def test_all_exported_spans_of_the_reviewed_files_are_classified(self):
        data = self.check(self.text)
        self.assertEqual(Counter(path for path, _, _ in data), {
            'crates/tdns-engine/src/lib.rs': 19, 'crates/tdnsd/src/dns.rs': 24,
            'crates/tdnsd/src/forwarding.rs': 30, 'crates/tdnsd/src/main.rs': 116,
            'crates/tdns-wire/src/datagram.rs': 172,
            'crates/tdns-resolver/src/backend.rs': 128,
            'crates/tdns-resolver/src/lib.rs': 181,
        })
        self.assertEqual(Counter(row['status'] for row in data.values()), {
            'proposed critical': 667, 'proposed noncritical': 3,
        })
        row = data['crates/tdnsd/src/dns.rs', 758, 21]
        self.assertEqual(row['scopes'], ['S03-RECURSE', 'S04-ALLOW'])
        self.assertEqual(row['pair_status'], 'not reviewed for this inventory')

    def test_wire_callbacks_keep_separate_ids_from_their_callers(self):
        data = self.check(self.text)
        path = 'crates/tdns-wire/src/datagram.rs'
        for caller, callback in (((464, 24), (464, 75)), ((702, 12), (708, 17)),
                                  ((748, 12), (750, 17)), ((822, 12), (824, 17))):
            with self.subTest(caller=caller, callback=callback):
                self.assertNotEqual(data[path, *caller]['decision_id'], data[path, *callback]['decision_id'])

    def test_resolver_nested_decisions_keep_their_own_ids_and_responsibilities(self):
        data = self.check(self.text)
        for path, caller, nested in (
            ('crates/tdns-resolver/src/backend.rs', (192, 20), (192, 48)),
            ('crates/tdns-resolver/src/backend.rs', (578, 24), (579, 25)),
            ('crates/tdns-resolver/src/backend.rs', (1162, 16), (1163, 17)),
            ('crates/tdns-resolver/src/lib.rs', (915, 16), (916, 17)),
        ):
            with self.subTest(path=path, caller=caller, nested=nested):
                self.assertNotEqual(data[path, *caller]['decision_id'], data[path, *nested]['decision_id'])
        for path, coordinate, scopes in (
            ('crates/tdns-resolver/src/backend.rs', (745, 25), ['S05-SHARING', 'S05-VALIDATION']),
            ('crates/tdns-resolver/src/lib.rs', (1587, 16), ['S03-EGRESS', 'S05-CACHE']),
        ):
            self.assertEqual(data[path, *coordinate]['scopes'], scopes)

    def test_a_review_cannot_silently_follow_a_changed_source_snapshot(self):
        text = self.mutate(lambda rows: rows[0].update(source_sha256='0' * 64))
        with self.assertRaisesRegex(ValueError, 'snapshot changed'):
            self.check(text)
        audit = json.loads(json.dumps(self.audit))
        audit['source_sha256']['crates/tdns-engine/src/lib.rs'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'snapshot changed'):
            parse_source_review(ROOT, audit, self.text)

    def test_duplicate_unknown_and_nonnumeric_coordinates_are_rejected(self):
        for field, value in (('line', '1'), ('line', 'true'), ('columns', '1'), ('columns', 'false'),
                             ('columns', '12,12'), ('columns', '35,12')):
            text = self.mutate(lambda rows: rows[0].update({field: value}))
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                self.check(text)
        with self.assertRaisesRegex(ValueError, 'duplicated'):
            self.check(self.mutate(lambda rows: rows.append(dict(rows[0]))))

    def test_owner_and_related_scopes_must_be_unambiguous(self):
        for field, value in (('owner', 'S16'), ('owner', 'S03/EGRESS'),
                             ('related_scopes', 'S03-UDP'), ('related_scopes', 'S04-ALLOW,S03-EGRESS'),
                             ('related_scopes', 'S04-ALLOW,S04-ALLOW')):
            text = self.mutate(lambda rows: rows[0].update({field: value}))
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, 'responsibility or status'):
                self.check(text)

    def test_one_stable_id_cannot_describe_two_different_decisions(self):
        def duplicate_id(rows):
            rows[1]['decision_id'] = rows[0]['decision_id']
        with self.assertRaisesRegex(ValueError, 'conflicting meanings'):
            self.check(self.mutate(duplicate_id))

    def test_noncritical_proposals_do_not_authorize_exclusions_or_approval(self):
        for status in ('accepted', 'approved critical', 'approved noncritical', 'excluded'):
            text = self.mutate(lambda rows: rows[0].update(status=status))
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, 'responsibility or status'):
                self.check(text)
