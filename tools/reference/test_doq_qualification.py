import copy
import json
from pathlib import Path
import unittest

from verify_doq_qualification import check_allocations, check_decisions, check_perf, check_query_bounds, check_socket

ROOT = Path(__file__).resolve().parents[2] / 'evidence'


class Qualification(unittest.TestCase):
    def test_prewrite_retry_and_branch_attribution_controls(self):
        report = json.loads((ROOT / 's03/doq-cache-default-b83dc4c.json').read_bytes())
        incorrect = copy.deepcopy(report)
        incorrect['observations']['cases']['stream-prewrite']['peer_queries'].insert(0, [0, 0])
        with self.assertRaisesRegex(ValueError, 'retry'):
            check_decisions(incorrect, 'default')
        site, = [s for s in report['occurrences'] if s['file'].endswith('doq_client.rs')
                 and s['span'][:2] == [200, 27] and s['counts']]
        site['counts']['stream-prewrite'] = [0, 1]
        with self.assertRaisesRegex(ValueError, 'branch observation'):
            check_decisions(report, 'default')

    def test_absent_loss_and_hot_refetch_controls(self):
        data = ROOT / 's15/doq-cache-qualification'
        shaped, mixed = [json.loads((data / name).read_bytes()) for name in ('netem.json', 'mixed-ttl.json')]
        identities = (mixed['baseline_sha256'], mixed['candidate_sha256'])
        incorrect = copy.deepcopy(shaped)
        incorrect['runs'][0]['qdisc']['drops'] = 0
        with self.assertRaisesRegex(ValueError, 'impairment'):
            check_perf(incorrect, mixed, *identities)
        mixed['runs'][1]['cycles'][0]['hot_peer_calls'] = 1
        with self.assertRaisesRegex(ValueError, 'upstream attribution'):
            check_perf(shaped, mixed, *identities)

    def test_allocator_and_socket_peer_controls(self):
        data = ROOT / 's15/doq-cache-qualification'
        allocations = json.loads((data / 'allocations.json').read_bytes())
        allocations['runs'][1]['upstream'] = 1
        with self.assertRaisesRegex(ValueError, 'peer attribution'):
            check_allocations(allocations, allocations['baseline_sha256'], allocations['candidate_sha256'])
        sockets = json.loads((data / 'socket-recovery.json').read_bytes())
        sockets['runs'][1]['distributed'][-1]['unanswered_ids'] = []
        with self.assertRaisesRegex(ValueError, 'admission boundary'):
            check_socket(sockets, sockets['binary_sha256'])

    def test_api_query_guard_error_order_and_skipped_operands(self):
        path = ROOT / 's03/doq-query-bounds/llvm-default.json'
        data = json.loads(path.read_bytes())
        daemon = data['artifacts']['daemon']
        data['trials']['pooled']['expired-id']['result'] = 'TimedOut silent'
        with self.assertRaisesRegex(ValueError, 'guard outcome'):
            check_query_bounds(data, 'default', True, daemon)
        data = json.loads(path.read_bytes())
        data['trials']['one-shot']['short']['vector'] = 'TFFF'
        with self.assertRaisesRegex(ValueError, 'guard profile'):
            check_query_bounds(data, 'default', True, daemon)
