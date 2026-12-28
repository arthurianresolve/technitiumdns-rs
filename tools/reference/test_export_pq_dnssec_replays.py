"""Negative controls for PQ DNSSEC evidence publication."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from export_pq_dnssec_replays import ROOT, digest, load_pair, verify_algorithm_record, verify_summary_digest


class PqReplayExportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.paths = [self.root / 'a', self.root / 'b']
        self.summary = {
            'case': 'S05-PQ-DNSSEC-001',
            'source_commit': 'a' * 40,
            'cases': [{'workload': 'dnssec_algorithm_18', 'expected': 'secure'}],
        }
        for index, path in enumerate(self.paths):
            path.mkdir()
            manifest = {
                'case': self.summary['case'],
                'source_commit': self.summary['source_commit'],
                'test_process': 100 + index,
                'rustc': 'rustc 1.99.1 (test)',
                'cargo_lock_sha256': 'c' * 64,
                'test_binary_sha256': 'd' * 64,
                'daemon_binary_sha256': 'e' * 64,
                'peer_binary_sha256': 'f' * 64,
                'network_namespace': {
                    'inner_namespace': f'net:[{index + 10}]',
                    'outer_namespace': 'net:[1]',
                    'interfaces': [{'ifname': 'lo'}],
                    'routes': {'ipv4': [{'dev': 'lo'}], 'ipv6': [{'dev': 'lo'}]},
                },
            }
            (path / 'run.json').write_text(json.dumps(manifest))
            (path / 'summary.json').write_text(json.dumps(self.summary))

    def tearDown(self):
        self.temporary.cleanup()

    def update_manifest(self, index, **changes):
        path = self.paths[index] / 'run.json'
        manifest = json.loads(path.read_bytes())
        manifest.update(changes)
        path.write_text(json.dumps(manifest))

    def test_two_distinct_loopback_runs_are_accepted(self):
        summary, runs = load_pair(self.paths, self.summary['case'])
        self.assertEqual(summary, self.summary)
        self.assertEqual([run['test_process'] for run in runs], [100, 101])

    def test_different_typed_summaries_are_rejected(self):
        changed = dict(self.summary, cases=[])
        (self.paths[1] / 'summary.json').write_text(json.dumps(changed))
        with self.assertRaisesRegex(ValueError, 'different typed summaries'):
            load_pair(self.paths, self.summary['case'])

    def test_reused_process_is_rejected(self):
        self.update_manifest(1, test_process=100)
        with self.assertRaisesRegex(ValueError, 'distinct test processes'):
            load_pair(self.paths, self.summary['case'])

    def test_binary_identity_change_is_rejected(self):
        self.update_manifest(1, daemon_binary_sha256='0' * 64)
        with self.assertRaisesRegex(ValueError, 'executable identities differ'):
            load_pair(self.paths, self.summary['case'])

    def test_non_loopback_run_is_rejected(self):
        self.update_manifest(1, network_namespace={
            'inner_namespace': 'net:[11]', 'outer_namespace': 'net:[1]',
            'interfaces': [{'ifname': 'eth0'}], 'routes': {'ipv4': [{'dev': 'eth0'}]},
        })
        with self.assertRaisesRegex(ValueError, 'isolated to loopback'):
            load_pair(self.paths, self.summary['case'])

    def test_missing_loopback_route_is_rejected(self):
        self.update_manifest(1, network_namespace={
            'inner_namespace': 'net:[11]', 'outer_namespace': 'net:[1]',
            'interfaces': [{'ifname': 'lo'}],
            'routes': {'ipv4': [{'dev': 'lo'}], 'ipv6': []},
        })
        with self.assertRaisesRegex(ValueError, 'isolated to loopback'):
            load_pair(self.paths, self.summary['case'])

    def test_algorithm_record_from_previous_peer_is_historical(self):
        path = ROOT / 'evidence/s05/pq-dnssec-algorithms-9f3b9e2.json'
        checksum = hashlib.sha256(path.read_bytes()).hexdigest()
        commit = json.loads(path.read_bytes())['summary']['source_commit']
        verify_algorithm_record(path, checksum, commit, require_current=False)
        with self.assertRaisesRegex(ValueError, 'peer differs from current source'):
            verify_algorithm_record(path, checksum, commit, require_current=True)

    def test_offline_algorithm_record_rechecks_run_and_workload_identity(self):
        source = ROOT / 'evidence/s05/pq-dnssec-algorithms-4849ae67.json'
        path = self.root / 'report.json'
        for change in ('case', 'boolean-pid', 'negative-pid', 'digest', 'duplicate-workload'):
            with self.subTest(change=change):
                report = json.loads(source.read_bytes())
                summary = report['summary']
                first, second = report['runs']
                if change == 'case':
                    first['case'] = 'S05-PQ-DNSSEC-002'
                elif change == 'boolean-pid':
                    first['test_process'] = True
                elif change == 'negative-pid':
                    second['test_process'] = -1
                elif change == 'digest':
                    for row in (first, second, summary):
                        row['daemon_binary_sha256'] = 'x' * 64
                else:
                    summary['cases'][1] = summary['cases'][0]
                report['replay_summary_sha256'] = digest(
                    json.dumps(summary, separators=(',', ':'), sort_keys=True).encode())
                path.write_text(json.dumps(report))
                with self.assertRaisesRegex(ValueError, 'run identity|distinct workloads|distinct test processes'):
                    verify_algorithm_record(path, digest(path.read_bytes()),
                                            summary['source_commit'], require_current=False)

    def test_summary_digest_binds_typed_summary(self):
        report = {
            'summary': self.summary,
            'replay_summary_sha256': digest(
                json.dumps(self.summary, separators=(',', ':'), sort_keys=True).encode()),
        }
        verify_summary_digest(report)
        report['summary']['cases'][0]['expected'] = 'bogus'
        with self.assertRaisesRegex(ValueError, 'summary digest changed'):
            verify_summary_digest(report)


if __name__ == '__main__':
    unittest.main()
