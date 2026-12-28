"""Mutation checks for the admission, queue and held-owner evidence."""

import copy
import unittest

from runtime_test_fixture import check_replay
from denial_replay import pinned
from verify_background import REPORT, REPORT_SHA, MS, Trace, check_mixed, check_single, validate, verify


class BackgroundTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = pinned(REPORT, REPORT_SHA)

    def test_complete_archived_replay(self):
        expected = dict(processes=24, clients=632, replies=248, peers=112, snapshots=136)
        self.assertEqual(check_replay(self, verify, self.record), expected)

    def test_provenance_schedule_and_identity(self):
        for alter in (
            lambda r: r['sources'].pop('tools/reference/ResolverBackground.cs'),
            lambda r: r['binaries'].update(stock=r['binaries']['driver']),
            lambda r: r['rows'][0]['identity']['assemblies'].pop(),
            lambda r: r['rows'][0]['identity'].update(workers=2),
            lambda r: r['rows'][1]['identity'].update(pid=r['rows'][0]['identity']['pid']),
            lambda r: r['rows'][2]['profile']['limits'].update(foreground_reserved=True),
            lambda r: r['rows'][9]['profile'].update(burst=8),
            lambda r: r['rows'].pop(),
        ):
            candidate = copy.deepcopy(self.record)
            alter(candidate)
            with self.assertRaises(ValueError):
                validate(candidate, require_current=False)

    def reject(self, index, action, key, change, *, publication=False):
        row = copy.deepcopy(self.record['rows'][index])
        event, = [e for e in row['events'] if e[1:3] == [action, key]
                  and (not publication or e[3][0] == '192.0.2.2')]
        change(event)
        with self.assertRaises(ValueError):
            (check_mixed if row['profile']['kind'] == 'mixed' else check_single)(Trace(row))

    def test_single_worker_ownership_and_wire(self):
        self.reject(0, 'state', 'busy', lambda e: e[3].update(queued=0))
        self.reject(1, 'state', 'busy', lambda e: e[3].update(prefetch_in_use=0))
        self.reject(2, 'state', 'busy', lambda e: e[3]['counts'].update(background_limit=0))
        self.reject(3, 'state', 'busy', lambda e: e[3].update(prefetch_limit=1))
        self.reject(4, 'peer', 'interactive', lambda e: e[3].update(do=True))
        self.reject(5, 'reply', 'trigger', lambda e: e[3].update(ede=[]))
        self.reject(6, 'reply', 'retained', lambda e: e[3]['records'][0].update(address='192.0.2.2'))
        self.reject(7, 'reply', 'retained', lambda e: e[3]['records'][0].update(ttl=30))
        self.reject(7, 'state', 'final', lambda e: e[3]['counts'].update(refresh_limit=1))

    def test_deadlines_and_silence(self):
        self.reject(0, 'silent', ['miss'], lambda e: e.__setitem__(0, e[0] - 25 * MS))
        self.reject(5, 'reply', 'trigger', lambda e: e.__setitem__(0, e[0] - 50 * MS))
        self.reject(8, 'reply', 'stale-join', lambda e: e.__setitem__(0, e[0] - 50 * MS))
        self.reject(9, 'peer', 'queued', lambda e: e.__setitem__(0, 0))

    def test_partial_pressure_and_queue_ownership(self):
        for index in (8, 9, 10, 11):
            with self.subTest(index=index):
                self.reject(index, 'state', 'background', lambda e: e[3].update(background_in_use=1))
                self.reject(index, 'state', 'capacity', lambda e: e[3].update(worker_acquisition_waiters=0))
                self.reject(index, 'state', 'queue-32', lambda e: e[3]['counts'].update(worker_queue_full=31))
                self.reject(index, 'state', 'stale-returned', lambda e: e[3].update(waiters_in_use=4))
                self.reject(index, 'state', 'joined-full', lambda e: e[3]['counts'].update(shared_lookups=2))
                self.reject(index, 'state', 'waiters-16', lambda e: e[3]['counts'].update(waiter_limit=15))
                self.reject(index, 'state', 'progress', lambda e: e[3].update(refresh_in_use=0))
                self.reject(index, 'state', 'drained', lambda e: e[3].update(quiescent=1))
                self.reject(index, 'state', 'final', lambda e: e[3].update(failure_entries=1))
        self.reject(8, 'state', 'capacity', lambda e: e[3].update(ingress_slots_per_peer=64))
        self.reject(9, 'state', 'background', lambda e: e[3]['counts'].update(background_limit=0))
        self.reject(10, 'state', 'background', lambda e: e[3]['counts'].update(refresh_limit=0))
        self.reject(11, 'state', 'background', lambda e: e[3]['counts'].update(prefetch_limit=0))

    def test_mixed_transport_replies_and_publication(self):
        self.reject(8, 'tcp', 'joined', lambda e: e.__setitem__(1, 'udp'))
        self.reject(9, 'reply', 'joined', lambda e: e[3].update(id=1))
        self.reject(10, 'reply', 'local', lambda e: e.__setitem__(3, '0' * 64))
        self.reject(11, 'peer', 'drop-0', lambda e: e.__setitem__(2, 'drop-1'))
        self.reject(11, 'release', 'refresh', lambda e: e.__setitem__(3, ['192.0.2.1', 1]), publication=True)
        self.reject(11, 'reply', 'warm-prefetch', lambda e: e[3]['records'][0].update(ttl=20))
