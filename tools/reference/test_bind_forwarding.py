import json
import socket
import unittest
from unittest.mock import patch

from check_bind_ipv6_forwarding import NAME, check_trials
from check_bind_parent_ds import ROOT, tcp_exchange


class BindTcpFramingTests(unittest.TestCase):
    def exchange(self, reply):
        client, server = socket.socketpair()
        with client, server, patch('socket.create_connection', return_value=client):
            server.sendall(reply)
            server.shutdown(socket.SHUT_WR)
            return tcp_exchange(('::1', 15354), b'query')

    def test_fragment_at_eof(self):
        for wire in (b'', b'\x00', b'\x00\x02a'):
            with self.subTest(wire=wire), self.assertRaises(EOFError):
                self.exchange(wire)

    def test_complete_frame(self):
        self.assertEqual(self.exchange(b'\x00\x02ab'), b'ab')


class BindIpv6EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.trials = json.loads((ROOT / 'evidence/s05/pq-dnssec-bind-ipv6-4b36462.json').read_bytes())['trials']

    def test_incomplete_profiles(self):
        with self.assertRaises(ValueError):
            check_trials(self.trials[:-1])

    def test_observer_controls(self):
        row = self.trials[0]
        for field, value, reason in [
            ('tls_control', dict(row['tls_control'], group='X25519'), 'negotiation'),
            ('sources', [], 'source'),
            ('connections', 2, 'connection reuse'),
            ('warm_queries', [[NAME, 'A']], 'warm peer work'),
            ('cold_queries', [[NAME, 'A']], 'cold chain'),
            ('cold', dict(row['cold'], ad=False), 'client outcome'),
            ('named_pid', row['daemon_pid'], 'reused process'),
            ('namespace', row['outer_namespace'], 'network isolation'),
        ]:
            with self.subTest(field=field), patch.dict(row, {field: value}):
                with self.assertRaisesRegex(ValueError, reason):
                    check_trials(self.trials)

    def test_transport_failure_cannot_count_as_bogus_dnssec(self):
        rejected = self.trials[-1]
        with patch.dict(rejected, cold=dict(rejected['cold'], ede=[6])):
            with self.assertRaisesRegex(ValueError, 'client outcome'):
                check_trials(self.trials)
