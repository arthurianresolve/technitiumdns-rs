"""Mutation checks for connection identity, quiet intervals and cache retention."""
import json
from pathlib import Path
import unittest

from compare_resolver_pressure_reuse import verify_record, verify_views


EVIDENCE = Path(__file__).resolve().parents[2] / 'evidence/s05'


def fixture(name):
    prefix = 'resolver-' + name
    return (json.loads((EVIDENCE / (prefix + '-reference.json')).read_bytes()),
            (EVIDENCE / (prefix + '-inputs.json')).read_bytes())


class PressureReuseTests(unittest.TestCase):
    def test_expired_entry_cannot_be_reported_as_live(self):
        record, inputs = fixture('cache-pressure')
        record['trial']['rows'][2]['retained'][-1]['expired'] = False
        with self.assertRaisesRegex(ValueError, 'retained RR changed'):
            verify_record(record, inputs)

    def test_warm_doq_query_must_be_quiet(self):
        record, inputs = fixture('doq-reuse')
        record['trial']['rows'][-1]['peer_requests'] = 1
        with self.assertRaisesRegex(ValueError, 'peer count changed'):
            verify_record(record, inputs)

    def test_missing_group_route_is_rejected(self):
        record, inputs = fixture('doq-views')
        record['trial']['routes'][2]['routes'] = []
        with self.assertRaisesRegex(ValueError, 'unexpected view route'):
            verify_record(record, inputs)

    def test_two_peer_endpoints_cannot_normalize_to_one_connection(self):
        record, inputs = fixture('doq-views')
        trial = record['trial']
        for row in trial['rows']:
            row['client'] = row['client'].replace('*', '44321')
            for peer in row['peers']:
                peer['requester'] = peer['requester'].replace('*', '44500')
        trial['rows'][2]['peers'][0]['requester'] = '127.0.0.1:44501'
        with self.assertRaisesRegex(ValueError, 'wrong connection or client counts'):
            verify_views(record['provenance'], trial, json.loads(inputs), frozen=False)
