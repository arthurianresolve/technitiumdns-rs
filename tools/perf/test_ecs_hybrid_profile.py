"""Tests for the source-bound MI-028 hybrid lookup comparison."""

from pathlib import Path
import subprocess
import unittest

import ecs_hybrid_profile as hybrid
import ecs_prefix_profile as profile


class EcsHybridProfileTests(unittest.TestCase):
    def test_trial_uses_the_pinned_scanner_and_current_hybrid_source(self):
        scanner = subprocess.check_output(
            ['git', 'show', f'{hybrid.BASELINE_COMMIT}:{hybrid.BASELINE_SOURCE}'],
            cwd=hybrid.ROOT,
            text=True,
        )
        candidate = (hybrid.ROOT / hybrid.BASELINE_SOURCE).read_text()
        self.assertEqual(hybrid.library('scan'), scanner + profile.MEASURE_VECTOR)
        self.assertEqual(hybrid.library('index'), candidate + profile.MEASURE_VECTOR)
        self.assertNotIn('ECS_SCOPE_INDEX_THRESHOLD', scanner)
        self.assertIn('ECS_SCOPE_INDEX_THRESHOLD: usize = 16', candidate)
        self.assertIn('select_indexed_ecs_scope_by', candidate)

    def test_trial_configuration_restores_the_historical_profile_helpers(self):
        old_library = profile.library
        old_inputs = profile.INPUTS
        with hybrid.configured_profile():
            self.assertIs(profile.library, hybrid.library)
            self.assertEqual(profile.INPUTS[-1], hybrid.HARNESS)
        self.assertIs(profile.library, old_library)
        self.assertEqual(profile.INPUTS, old_inputs)


if __name__ == '__main__':
    unittest.main()
