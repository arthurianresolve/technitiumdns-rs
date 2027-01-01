"""Preserve original producers while checking the response-phase repair correction."""

import copy
import hashlib
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from compare_native_doh_fin import verify as verify_cohort
from runtime_source import same_runtime_source
from runtime_test_fixture import REPLAY_FIXTURE, recorded_runtime
import verify_native_doh_fin as publication


class DohBodyPublicationTests(unittest.TestCase):
    def test_current_cohort_requalifies_all_capture_inputs(self):
        with recorded_runtime(REPLAY_FIXTURE, 'verify_native_doh_fin', 'compare_native_doh_fin'):
            result = publication.verify_publication(
                publication.CURRENT, publication.CURRENT_PINS, current=False)
        self.assertEqual(result['reply_differences'], [])
        publication.require_no_body_replay(result)
        # Both routes disable validation. Technitium clears upstream DO, while
        # Rust requests signatures for later DO=1 cache reads. This DO=0 client
        # receives no unsolicited signatures and no AD claim from either server.
        for row in result['upstream_comparisons']:
            with self.subTest(protocol=row['protocol'], mode=row['mode']):
                self.assertEqual(row['original_dnssec_ok'], [False] * 4)
                self.assertEqual(row['rust_dnssec_ok'], [True] * 4)
        metadata = json.loads((publication.CURRENT / 'execution.json').read_bytes())
        self.assertEqual(len(metadata['executions']), 12)
        self.assertNotIn('reference_source_commit', metadata)
        self.assertEqual(metadata['build_source_commit'], metadata['source_commit'])
        self.assertEqual(metadata['daemon_build']['source_commit'], metadata['source_commit'])
        previous = json.loads((publication.PRE_INDEXED_CACHE / 'execution.json').read_bytes())
        self.assertNotEqual(previous['build_source_commit'], previous['source_commit'])

    def test_candidate_cannot_reuse_a_different_runtime(self):
        metadata = json.loads((publication.CURRENT / 'execution.json').read_bytes())
        if same_runtime_source(publication.ROOT, metadata['source_commit'], 'HEAD'):
            publication.require_no_body_replay(publication.verify())
        else:
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
                publication.verify()

    def test_current_cohort_uses_twelve_fresh_processes(self):
        old_pids = {json.loads(path.read_bytes())['process']
                    for folder in (publication.COHORT, publication.CORRECTED, publication.BODY_CORRECTED,
                                   publication.PRE_FEED_REFRESH, publication.PRE_FEED_REGISTRY,
                                   publication.PRE_UDP_REFRESH, publication.PRE_DNSCRYPT_OWNERSHIP,
                                   publication.PRE_UDP_SUPPLEMENT, publication.PRE_PERSISTENCE,
                                   publication.PRE_NATIVE_QUIC, publication.PRE_REPORT_TEST, publication.PRE_POLICY_REFRESH,
                                   publication.PRE_INDEXED_CACHE, publication.PRE_DESTINATION_REFRESH)
                    for path in folder.glob('*-tls*-*.json')}
        pids = [json.loads(path.read_bytes())['process']
                for path in publication.CURRENT.glob('*-tls*-*.json')]
        self.assertEqual(len(pids), 12)
        self.assertEqual(len(set(pids)), 12)
        self.assertFalse(old_pids.intersection(pids))

    def test_body_correction_preserves_replies_and_do_finding(self):
        result = publication.verify_body_corrected(current=False)
        self.assertEqual(result['client_replies'], 84)
        self.assertEqual(result['reply_differences'], [])
        for row in result['upstream_comparisons']:
            self.assertEqual(row['rust_posts'], 4)
            self.assertEqual(row['rust_fin_commands'], 1)
            self.assertEqual(set(row['original_dnssec_ok']), {False})
            self.assertEqual(set(row['rust_dnssec_ok']), {True})
        self.assertEqual(result['independent_review'], 'pending')

    def test_only_original_processes_are_reused(self):
        original_pids, rust_pids = [], []
        for path in publication.BODY_CORRECTED.glob('*-tls*-*.json'):
            if path.name.startswith('original-'):
                self.assertEqual(path.read_bytes(), (publication.CORRECTED / path.name).read_bytes())
                original_pids.append(json.loads(path.read_bytes())['process'])
            else:
                rust_pids.append(json.loads(path.read_bytes())['process'])
        old_pids = {json.loads(path.read_bytes())['process']
                    for folder in (publication.COHORT, publication.CORRECTED)
                    for path in folder.glob('*-tls*-*.json')}
        self.assertEqual(len(original_pids), 4)
        self.assertEqual(len(set(rust_pids)), 8)
        self.assertFalse(old_pids.intersection(rust_pids))
        self.assertEqual((publication.BODY_CORRECTED / 'reference.json').read_bytes(),
                         (publication.CORRECTED / 'reference.json').read_bytes())

    def reject_metadata(self, mutate, message):
        with TemporaryDirectory() as temporary:
            cohort = Path(temporary) / 'cohort'
            shutil.copytree(publication.BODY_CORRECTED, cohort)
            path = cohort / 'execution.json'
            metadata = json.loads(path.read_bytes())
            mutate(metadata)
            path.write_text(json.dumps(metadata))
            with self.assertRaisesRegex(ValueError, message):
                verify_cohort(cohort, current=False)

    def test_reference_cannot_be_relabelled_as_candidate_execution(self):
        self.reject_metadata(lambda m: m.update(reference_source_commit=m['source_commit']),
                             'capture revisions differ')

    def test_original_execution_record_is_hash_bound(self):
        self.reject_metadata(lambda m: m['reference_capture_record'].update(sha256='0' * 64),
                             'reused reference record differs')

    def test_incomplete_capture_inventory_cannot_qualify_for_reuse(self):
        self.reject_metadata(lambda m: m['source_sha256'].pop('tools/reference/doh_fin_peer.py'),
                             'producer or input inventory differs')

    def test_reuse_cannot_change_runner_identity(self):
        self.reject_metadata(lambda m: m.update(runner_sha256='0' * 64),
                             'producer or input inventory differs')

    def test_rehashed_frozen_manifest_cannot_replace_the_original(self):
        with TemporaryDirectory() as temporary:
            cohort = Path(temporary) / 'cohort'
            shutil.copytree(publication.BODY_CORRECTED, cohort)
            path = cohort / 'reference.json'
            frozen = json.loads(path.read_bytes())
            frozen['observation_sha256']['original-tls12-1.json'] = '0' * 64
            path.write_text(json.dumps(frozen))
            metadata_path = cohort / 'execution.json'
            metadata = json.loads(metadata_path.read_bytes())
            metadata['reference_sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
            metadata_path.write_text(json.dumps(metadata))
            with self.assertRaisesRegex(ValueError, 'producer or input inventory differs'):
                verify_cohort(cohort, current=False)

    def test_reintroduced_replay_fails_publication_policy(self):
        result = publication.verify_body_corrected(current=False)
        result['upstream_comparisons'][0].update(rust_posts=5, rust_fin_commands=2)
        with self.assertRaisesRegex(ValueError, 'body replay remains'):
            publication.require_no_body_replay(result)

    def test_missing_comparison_does_not_count_as_no_replay(self):
        result = copy.deepcopy(publication.verify_body_corrected(current=False))
        result['upstream_comparisons'].pop()
        with self.assertRaisesRegex(ValueError, 'comparison set differs'):
            publication.require_no_body_replay(result)


if __name__ == '__main__':
    unittest.main()
