"""Reject timing, publication, restart and observer changes in the frozen schedule."""

import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from compare_feed_schedule import compare, phase_controls
import verify_feed_schedule as publication


class FeedScheduleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = {
            key: [json.loads((publication.FOLDER / key / f'{prefix}-{n}.json').read_bytes())
                  for n in (1, 2)] for key, prefix in publication.PREFIXES.items()
        }

    def reject(self, key, mutate, message):
        runs = copy.deepcopy(self.runs)
        mutate(runs[key][0])
        with self.assertRaisesRegex(ValueError, message):
            compare(runs['original-hour'], runs['original-warm'], runs['rust-hour'])

    def test_published_comparison_retains_scope_and_findings(self):
        result = publication.verify()['result']
        self.assertEqual(result['original_processes'], 8)
        self.assertEqual(result['rust_processes'], 4)
        self.assertEqual(result['original_waiting_snapshots'], 120)
        self.assertEqual(result['rust_waiting_snapshots'], 118)
        self.assertEqual(result['independent_review'], 'pending')
        self.assertIn('one extra canary', result['restart_http_difference'])
        self.assertEqual(result['observer_controls']['control_processes'], 4)
        self.assertIs(result['observer_controls']['elapsed_hour_credit'], False)

    def test_offline_checker_needs_no_live_dns_or_http_peer(self):
        subprocess.run([sys.executable, '-B', '-c',
                        "import sys; sys.modules['dns'] = None; sys.modules['h2'] = None; import verify_feed_schedule"],
                       cwd=Path(__file__).parent, check=True)

    def test_short_interval_cannot_replace_hourly_evidence(self):
        self.reject('rust-hour', lambda r: r.update(interval_seconds=5), 'full-hour interval')

    def test_short_elapsed_wait_cannot_replace_an_hour(self):
        self.reject('original-hour', lambda r: r.update(periodic_wait_ms=5000), 'real elapsed hour')

    def test_held_original_response_cannot_publish_new_membership(self):
        self.reject('original-hour', lambda r: r['steps'][3].update(blocked=['current', 'canary']),
                    'original membership')

    def test_waiting_cannot_advance_original_aggregate_clock(self):
        self.reject('original-hour', lambda r: r['steps'][3].update(last_updated_on_utc=r['steps'][3]['utc_now']),
                    'waiting advanced aggregate clock')

    def test_warm_original_clock_reset_cannot_be_hidden(self):
        self.reject('original-warm', lambda r: r['steps'][2].update(last_updated_on_utc=r['steps'][1]['last_updated_on_utc']),
                    'aggregate clock reset')

    def test_wall_clock_mutation_is_not_elapsed_time(self):
        self.reject('original-hour', lambda r: r['steps'][3].update(utc_now=r['steps'][2]['utc_now']),
                    'UTC and monotonic elapsed disagree')

    def test_reference_assembly_substitution_is_rejected(self):
        self.reject('original-hour', lambda r: r['processes'][0]['assemblies'][0].update(sha256='0' * 64),
                    'reference assembly')

    def test_process_reuse_is_rejected(self):
        self.reject('original-hour', lambda r: r['processes'][1].update(pid=r['processes'][0]['pid']),
                    'process reused')

    def test_rust_waiting_cache_cannot_change(self):
        def mutate(run):
            step = next(s for s in run['steps'] if s['phase'] == 'waiting')
            step['cache']['subject'] = '0' * 64
        self.reject('rust-hour', mutate, 'accepted cache')

    def test_rust_warm_cache_cannot_change(self):
        self.reject('rust-hour', lambda r: r['steps'][-1]['cache'].update(subject='0' * 64),
                    'accepted cache')

    def test_rust_held_response_cannot_lose_canary_policy(self):
        def mutate(run):
            step = next(s for s in run['steps'] if s['phase'] == 'held-periodic')
            step['replies']['canary'].update(rcode='REFUSED', flags=0x8105, authority_count=0)
        self.reject('rust-hour', mutate, 'DNS membership')

    def test_periodic_request_must_retain_original_validator(self):
        def mutate(run):
            row = [r for r in run['peer_requests'] if r['source'] == 'subject'][1]
            row['validators'] = []
        self.reject('rust-hour', mutate, 'per-source HTTP sequence')

    def test_extra_canary_request_cannot_be_erased(self):
        self.reject('rust-hour', lambda r: r['peer_requests'].pop(), 'per-source HTTP sequence')

    def test_unknown_staging_file_is_not_accepted_as_publication(self):
        self.reject('rust-hour', lambda r: r['steps'][0]['transient_files'][0].update(name='foreign-file'),
                    'transient cache identity')

    def test_short_control_cannot_claim_hourly_credit(self):
        runs = copy.deepcopy(self.runs['rust-phase-control'])
        runs[0]['interval_seconds'] = 3600
        with self.assertRaisesRegex(ValueError, 'separate from elapsed-hour evidence'):
            phase_controls(runs)

    def test_readiness_baseline_cannot_hide_startup_request(self):
        runs = copy.deepcopy(self.runs['rust-phase-control'])
        runs[0]['restart_peer_counts']['before_start'] = 5
        with self.assertRaisesRegex(ValueError, 'hidden by readiness baseline'):
            phase_controls(runs)

    def test_negative_assembly_control_must_reject_before_startup(self):
        control = dict(exit_code=0, assembly_control_rejected=False,
                       stdout_sha256=publication.sha(b''),
                       expected_message='Reference assembly digest mismatch: DnsServerCore')
        with self.assertRaisesRegex(ValueError, 'assembly-substitution control'):
            publication.assembly_control(control)

    def test_frozen_observation_is_hash_bound(self):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary) / 'cohort'
            shutil.copytree(publication.FOLDER, folder)
            (folder / 'rust-hour/rust-elapsed-hour-1.json').write_text('{}\n')
            with self.assertRaisesRegex(ValueError, 'observation or execution differs'):
                publication.verify(folder)


if __name__ == '__main__':
    unittest.main()
