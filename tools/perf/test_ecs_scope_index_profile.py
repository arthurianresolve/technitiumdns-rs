"""Correctness checks for paired ECS scope-index report reconstruction."""

import tempfile
from pathlib import Path
import unittest

import ecs_prefix_profile as trial
import ecs_scope_index_profile as profile


class EcsScopeIndexProfileTests(unittest.TestCase):
    def test_summary_reconstructs_full_paired_workload(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'scan.stdout'
            rows = [','.join(trial.HEADER)]
            for family in trial.FAMILIES:
                for scopes in trial.SCOPES:
                    count = 2 * scopes
                    writes = 2048
                    for sample in range(trial.SAMPLES):
                        rows.append(
                            f'{family},{scopes},{sample},60000,{writes},'
                            f'{100 + sample},{200 + sample},{300 + sample},'
                            f'{400 + sample},{count * 64}'
                        )
            path.write_text('\n'.join(rows) + '\n')
            summary = trial.summarize(path)
        self.assertEqual(len(summary), len(trial.FAMILIES) * len(trial.SCOPES))
        self.assertEqual(summary['ipv4/16']['lookup_ns'], 0.002)
        self.assertEqual(summary['ipv6/64']['vector_bytes'], 8192)

    def test_summary_rejects_changed_workload_denominator(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'scan.stdout'
            rows = [','.join(trial.HEADER)]
            for family in trial.FAMILIES:
                for scopes in trial.SCOPES:
                    count = 2 * scopes
                    writes = 2048
                    for sample in range(trial.SAMPLES):
                        workload = 59999 if family == 4 and scopes == 1 and sample == 0 else 60000
                        rows.append(
                            f'{family},{scopes},{sample},{workload},{writes},'
                            f'100,200,300,400,{count * 64}'
                        )
            path.write_text('\n'.join(rows) + '\n')
            with self.assertRaisesRegex(ValueError, 'invalid workload or duration'):
                trial.summarize(path)

    def test_profile_pins_runtime_harness_and_observation_inputs(self):
        self.assertIn('crates/tdns-cache/src/lib.rs', profile.INPUTS)
        self.assertIn('crates/tdns-cache/src/ecs_cache.rs', profile.INPUTS)
        self.assertIn('tools/perf/ecs_prefix_trial.rs', profile.INPUTS)
        self.assertIn('tools/perf/ecs_scope_index_profile.py', profile.INPUTS)
        self.assertIn('tools/perf/test_ecs_scope_index_profile.py', profile.INPUTS)
        self.assertIn('evidence/s05/overlap-views/rust-0ffdc971.json.gz', profile.INPUTS)


if __name__ == '__main__':
    unittest.main()
