"""Keep the supplemental physical executions distinct from their retained builds."""

import copy
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import runtime_source
from runtime_test_fixture import INDEXED_CACHE_FIXTURE, recorded_runtime
import verify_integrated_denial_supplement as supplement
import verify_forwarder_trials as trials


class DenialSupplementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(recorded_runtime(INDEXED_CACHE_FIXTURE, 'verify_integrated_denial_supplement',
                                               'replay_native_ecs_zero_denial', 'verify_forwarder_trials'))

    def test_current_source_pair_qualifies_without_new_build_or_acceptance_claims(self):
        self.assertEqual(supplement.verify(), dict(processes=4, cache_publications=16,
                                                  original_differences=18, accepted_pairs=0,
                                                  review='pending independent review'))

    def test_parent_stock_and_observer_images_must_match(self):
        build = json.loads((trials.FOLDER / 'build.json').read_bytes())
        for role in ('stock', 'observer'):
            changed = copy.deepcopy(build)
            changed[role]['binary_sha256'] = '0' * 64
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, 'parent images differ'):
                supplement.verify(changed)

    def test_supplement_cannot_reuse_a_primary_process_identity(self):
        manifest = json.loads((supplement.FOLDER / 'manifest.json').read_bytes())
        with self.assertRaisesRegex(ValueError, 'process identity reused'):
            supplement.verify(excluded_pids={manifest['process_ids'][0]})

    def test_stale_build_source_cannot_be_downgraded_to_archive_scope(self):
        with patch.object(runtime_source, 'same_runtime_source', return_value=False):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current'):
                supplement.verify()

    def test_publication_requires_the_exact_observed_records(self):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            for name in ('manifest.json', *supplement.FILES):
                shutil.copyfile(supplement.FOLDER / name, folder / name)
            for name in supplement.FILES:
                path = folder / name
                original = path.read_bytes()
                path.write_bytes(original + b' ')
                with patch.object(supplement, 'FOLDER', folder):
                    with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'observation differs'):
                        supplement.verify()
                path.write_bytes(original)

    def test_raw_capture_state_is_outside_the_normalized_publication(self):
        self.assertEqual({path.name for path in supplement.FOLDER.glob('*.json')},
                         {'manifest.json', *supplement.FILES})
        self.assertFalse(any(supplement.FOLDER.glob('raw-*.json')))


if __name__ == '__main__':
    unittest.main()
