"""Archived mutation tests must never confer current-runtime qualification."""

import copy
import gzip
import importlib
import inspect
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import runtime_source
import reply_expiry_requalification
from runtime_qualification import qualify_runtime_source
from runtime_test_fixture import CACHE, REPLAY_FIXTURE, checkout, recorded_runtime


ROOT = Path(__file__).resolve().parents[2]
CHECKERS = (
    'verify_udp_checked_ecs_cache', 'verify_private_ecs_routes',
    'verify_iterative_cache_boundary', 'verify_encrypted_padding',
    'verify_pinned_pq_positive', 'verify_vm108_cache', 'verify_denial_corpus', 'verify_validation_lifetimes',
    'verify_signed_original', 'verify_signed_shapes', 'verify_integrated_bounds',
    'verify_background', 'verify_denial_bounds', 'verify_stale_ttl', 'verify_signed_stale_ttl',
    'verify_authority_handoff', 'verify_denial_handoff', 'verify_insecure_child',
    'verify_s05_gap_evidence',
    'verify_s05_signed_ecs_current', 'verify_s05_integrated_authority_current',
    'verify_s05_current_scope_aggregate',
    'observe_multi_ede_cache', 'verify_zero_coexistence', 'verify_short_source_ecs',
    'verify_short_source_views', 'verify_absent_peer_ecs_views',
    'verify_checked_ecs_routes', 'verify_do_signature',
    'verify_encrypted_zero_denial', 'verify_exact_overlap',
    'verify_expired_inside', 'verify_expired_short_source',
    'verify_broad_expiry_routes', 'verify_broad_first',
    'verify_signed_zero_denial', 'verify_source_zero_routes',
    'verify_source_zero_views', 'verify_special_source_cap',
    'verify_overlap_views', 'verify_original_zero_coexistence',
    'verify_plain_retry', 'verify_ipv6_encrypted_zero_denial',
)


class ArchiveQualificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        build = json.loads(gzip.decompress((ROOT /
            'evidence/s03/current-refresh-1773846f/inventory.json.gz').read_bytes()))['build']
        cls.snapshot = build['runtime_source']
        cls.commit = build['source_commit']

    def test_pinned_checkouts_are_distinct_and_restore_checker_paths_on_error(self):
        import verify_zero_coexistence as checker

        folder = checker.FOLDER
        self.assertEqual(checker.ROOT, ROOT)
        with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
            with recorded_runtime(CACHE, checker.__name__) as root:
                self.assertNotEqual(root, ROOT)
                self.assertEqual(checker.ROOT, root)
                self.assertEqual(checker.FOLDER, root / folder.relative_to(ROOT))
                checker.validate_pair(checker.rust_reports(folder, require_current=True), require_current=True)
        self.assertEqual((checker.ROOT, checker.FOLDER), (ROOT, folder))
        self.assertNotEqual(runtime_source.objects(checkout(REPLAY_FIXTURE), 'HEAD'),
                            runtime_source.objects(checkout(CACHE), 'HEAD'))

    def test_default_verification_rejects_a_changed_current_runtime(self):
        actual = runtime_source.runtime_objects

        def changed(root, commit):
            snapshot = actual(root, commit)
            return {**snapshot, 'crates': '0'*40} if commit == 'HEAD' else snapshot

        for name in CHECKERS:
            checker = importlib.import_module(name)
            with self.subTest(checker=name):
                self.assertIs(inspect.signature(checker.verify).parameters['require_current'].default, True)
                with patch.object(runtime_source, 'runtime_objects', side_effect=changed), \
                        patch.object(reply_expiry_requalification, 'objects', side_effect=changed):
                    with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
                        checker.verify()

    def test_archive_validation_still_requires_the_recorded_snapshot(self):
        qualify_runtime_source(self.snapshot, ROOT, self.commit, require_current=False)
        altered = copy.deepcopy(self.snapshot)
        altered['objects']['crates'] = '0'*40
        with self.assertRaisesRegex(ValueError, 'runtime source snapshot differs from its commit'):
            qualify_runtime_source(altered, ROOT, self.commit, require_current=False)

    def test_nullable_legacy_capture_does_not_authorize_a_missing_submitted_snapshot(self):
        for snapshot in (None, {}, {'schema': True}, {'schema': '1'}):
            for mode in (True, False):
                with self.subTest(snapshot=snapshot, mode=mode), self.assertRaisesRegex(ValueError, 'snapshot missing or unsupported'):
                    qualify_runtime_source(snapshot, ROOT, self.commit, require_current=mode)

    def test_only_explicit_boolean_modes_are_supported(self):
        for mode in (None, 0, 1, 'false', [], {}):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, 'mode must be boolean'):
                qualify_runtime_source(self.snapshot, ROOT, self.commit, require_current=mode)


if __name__ == '__main__':
    unittest.main()
