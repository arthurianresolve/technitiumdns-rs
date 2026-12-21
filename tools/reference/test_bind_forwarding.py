from copy import deepcopy
import json
import socket
import unittest
from unittest.mock import patch

from check_bind_ipv6_forwarding import NAME, check_trials, verify_ecs_matrix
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

class BindEcsEvidenceTests(unittest.TestCase):
    def setUp(self):
        def read(name):
            return json.loads((ROOT / 'evidence/s05' / name).read_bytes())
        self.control, *self.single = [read(f'pq-dnssec-bind-family-{family}-09e2f5f.json') for family in (0, 4, 6)]
        self.paired = [read(f'pq-dnssec-bind-views-{family}-415bd15.json') for family in (4, 6)]
        self.previous = read('pq-dnssec-bind-ipv6-23bea84.json')

    def test_upstream_subnet_on_validation_query_or_uncapped_leaf(self):
        trials = self.single[1]['trials']
        for index, value in ((0, '2001:db8:1:101::17/128/0'), (1, '2001:db8:1:100::/56/0')):
            queries = deepcopy(trials[0]['cold_queries'])
            queries[index][2] = value
            with self.subTest(index=index), patch.dict(trials[0], cold_queries=queries):
                with self.assertRaisesRegex(ValueError, 'upstream ECS'):
                    check_trials(trials, 6)

    def test_cross_view_diagnostic_and_warm_client_echo(self):
        trials = self.paired[0]['trials']
        row = next(r for r in trials if r['scenario'] == 'mixed_bad_pq' and not r['strict'])
        ordinary, strict, warm, _ = row['reads']
        for target, change, reason in [
            (strict, dict(reply=ordinary['reply']), 'client outcome'),
            (warm, dict(reply=ordinary['reply']), 'client outcome'),
            (strict, dict(source=ordinary['source']), 'view schedule'),
            (strict, dict(queries=[]), 'cold chain'),
            (warm, dict(queries=ordinary['queries']), 'warm peer work'),
        ]:
            with self.subTest(reason=reason), patch.dict(target, change):
                with self.assertRaisesRegex(ValueError, reason):
                    check_trials(trials, 4, paired=True)

    def test_shared_view_must_reproduce_ordered_single_view_chain(self):
        # Both repeated runs retain all required query types. Compare the order
        # with the independently captured strict-view control.
        for trial in self.paired[0]['trials'][:2]:
            queries = trial['reads'][1]['queries']
            queries[1], queries[2] = queries[2], queries[1]
        with self.assertRaisesRegex(ValueError, 'differs from its isolated control'):
            verify_ecs_matrix(self.control, self.single, self.paired, self.previous, require_current=False)
