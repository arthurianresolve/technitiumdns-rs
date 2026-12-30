"""Keep PowerDNS background work separate from each cross-zone lookup."""

import unittest
from unittest.mock import Mock, patch

from replay_cross_zone_dnssec import query_delta, wait_for_root_refresh
from verify_cross_zone_dnssec import verify_trial


class CrossZoneQueries(unittest.TestCase):
    @patch('replay_cross_zone_dnssec.time.sleep')
    @patch('replay_cross_zone_dnssec.auth.peer_queries')
    def test_wait_for_late_refresh_without_issuing_another_query(self, queries, sleep):
        queries.side_effect = [[], [['udp', '127.0.0.23', '.', 'NS']]]
        wait_for_root_refresh('peer.log', Mock(**{'poll.return_value': None}))
        sleep.assert_called_once()

    @patch('replay_cross_zone_dnssec.time.monotonic', side_effect=[1, 6])
    @patch('replay_cross_zone_dnssec.auth.peer_queries', return_value=[])
    def test_missing_refresh_stops_capture(self, queries, clock):
        with self.assertRaisesRegex(ValueError, 'root refresh was not observed'):
            wait_for_root_refresh('peer.log', Mock(**{'poll.return_value': None}))

    def test_only_the_recursor_udp_root_ns_refresh_is_separate(self):
        source = '127.0.0.23'
        rust = '127.0.0.22'
        refresh = ['udp', source, '.', 'NS']
        rust_ns = ['udp', rust, '.', 'NS']
        work = [['udp', source, '.', 'DNSKEY'], ['tcp', source, '.', 'NS'],
                ['udp', source, 'test', 'NS'], ['udp', source, 'test', 'A']]
        # The refresh may arrive before the first lookup or while it is in flight.
        self.assertEqual(query_delta([refresh, *work], 1, source), sorted(work))
        self.assertEqual(query_delta([*work, refresh, rust_ns], 0, source), sorted(work))
        self.assertEqual(query_delta([*work, refresh, rust_ns], 0, rust), [rust_ns])

    def test_current_replay_requires_one_measured_refresh(self):
        refresh = ['udp', '127.0.0.23', '.', 'NS']
        for trial in ({}, {'recursor_root_refreshes': []},
                      {'recursor_root_refreshes': [refresh, refresh]}):
            with self.subTest(trial=trial), self.assertRaisesRegex(ValueError, 'root refresh'):
                verify_trial(trial, require_refresh=True)
