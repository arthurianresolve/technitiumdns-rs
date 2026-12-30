import hashlib
import json
import unittest

from runtime_test_fixture import REPLAY_FIXTURE, recorded_runtime
import verify_vm108_cache as checker
from verify_vm108_cache import (
    CURRENT, FOLDER, PRE_EXPIRY, PRE_LIFETIME, PRE_REFRESH, validate, validate_id_wrap, validate_plan, validate_replay_control,
    validate_measurements, validate_run, verify,
)


def record():
    return json.loads((FOLDER / 'report.json').read_bytes())


def replay():
    return json.loads((CURRENT.folder / 'report.json').read_bytes())


class Vm108CacheTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(recorded_runtime(REPLAY_FIXTURE, 'verify_vm108_cache'))

    def test_inconsistent_peak_excludes_the_whole_initial_attempt(self):
        path = PRE_LIFETIME.folder / 'excluded-rss.json'
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                         'ac30520d48c84fb7bbef5ebbd5fcd46b0731779b11e9876d9220e4fe6294c3ee')
        data = json.loads(path.read_bytes())
        validate_plan(json.loads((PRE_LIFETIME.folder / 'plan.json').read_bytes()), data)
        run = data['runs'][3]
        self.assertEqual(run['peak_kib'], 12020)
        self.assertEqual(max(cycle['rss_kib'] for cycle in run['cycles']), 12156)
        self.assertEqual(sum(cycle['rss_kib'] > run['peak_kib'] for cycle in run['cycles']), 246)
        with self.assertRaisesRegex(ValueError, 'resource samples differ'):
            validate_run(data, PRE_LIFETIME)

    def test_interrupted_comparison_cannot_supply_a_partial_pair(self):
        for campaign in (PRE_EXPIRY, PRE_REFRESH):
            with self.subTest(revision=campaign.revision):
                data = json.loads((campaign.folder / 'incomplete.json').read_bytes())
                self.assertEqual(len(data['runs']), 3)
                validate_plan(json.loads((campaign.folder / 'plan.json').read_bytes()), data)
                with self.assertRaisesRegex(ValueError, 'paired run missing'):
                    validate_run(data, campaign)

    def test_terminal_only_measurement_excluded_after_lifetime_fix(self):
        data = json.loads((PRE_EXPIRY.folder / 'excluded-rss.json').read_bytes())
        validate_plan(json.loads((PRE_EXPIRY.folder / 'excluded-plan.json').read_bytes()), data)
        self.assertEqual(data['builds'], json.loads((PRE_EXPIRY.folder / 'report.json').read_bytes())['builds'])
        run = data['runs'][0]
        self.assertEqual(run['peak_kib'], 11900)
        self.assertEqual(max(c['rss_kib'] for c in run['cycles']), 12084)
        self.assertEqual(sum(c['rss_kib'] > run['peak_kib'] for c in run['cycles']), 92)
        with self.assertRaisesRegex(ValueError, 'resource samples differ'):
            validate_measurements(data, paired=False)
        with self.assertRaisesRegex(ValueError, 'qualification identity'):
            validate_run(data, PRE_EXPIRY)

    def test_earlier_paired_capture_cannot_supply_current_measurements(self):
        data = json.loads((PRE_EXPIRY.folder / 'report.json').read_bytes())
        validate_run(data, PRE_EXPIRY)
        with self.assertRaisesRegex(ValueError, 'runtime source differs'):
            validate(data)

    def test_previous_cache_pairs_are_archive_only(self):
        for old in (checker.PRE_ACCOUNTING, checker.PRE_HYBRID, checker.PRE_DOH_BODY,
                    checker.PRE_PERSISTENCE, checker.PRE_NATIVE_QUIC, checker.PRE_INDEXED_CACHE):
            with self.subTest(revision=old.revision):
                data = json.loads((old.folder / 'report.json').read_bytes())
                validate_run(data, old)
                with self.assertRaisesRegex(ValueError, 'runtime source differs'):
                    validate(data)

    def test_rebuilt_baseline_requires_its_own_log_and_source_manifest(self):
        archived = record()['builds']['baseline']
        for field in ('build_log_sha256', 'runtime_source'):
            data = replay()
            data['builds']['baseline'][field] = archived[field]
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'rebuilt baseline'):
                validate(data)

    def test_each_paired_sample_and_observed_maximum_are_required(self):
        for key in ('memory_before', 'memory_after', 'cycle'):
            data = replay()
            run = data['runs'][0]
            row = run['cycles'][0] if key == 'cycle' else run[key]
            row['hwm_kib'] = row['rss_kib'] - 1
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'paired resource'):
                validate(data)
        data = replay()
        del data['runs'][0]['cycles'][10]['hwm_kib']
        with self.assertRaisesRegex(ValueError, 'paired resource'):
            validate(data)
        data = replay()
        data['runs'][0]['peak_kib'] += 1
        with self.assertRaisesRegex(ValueError, 'observed high-water'):
            validate(data)

    def test_previous_replay_stays_bound_to_its_own_release(self):
        data = json.loads((PRE_LIFETIME.folder / 'report.json').read_bytes())
        validate_run(data, PRE_LIFETIME)
        with self.assertRaisesRegex(ValueError, 'runtime source differs'):
            validate(data)
        with self.assertRaisesRegex(ValueError, 'stock release provenance'):
            validate_run(replay(), PRE_LIFETIME)
        data['builds']['candidate']['build_log_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'stock release provenance'):
            validate_run(data, PRE_LIFETIME)

    def test_paired_workload(self):
        self.assertEqual(verify(checker.FOLDER, require_current=False), 557056)

    def test_current_replay_and_archive_have_separate_build_bindings(self):
        self.assertEqual(verify(checker.FOLDER), 557056)
        with self.assertRaisesRegex(ValueError, 'runtime source differs'):
            validate(record())
        with self.assertRaisesRegex(ValueError, 'release build binding'):
            validate(replay(), require_current=False)
        with self.assertRaisesRegex(ValueError, 'mode must be boolean'):
            verify(require_current=0)

    def test_current_build_must_match_the_stock_compiler_artifacts(self):
        data = replay()
        data['builds']['candidate']['build_log_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'stock release provenance'):
            validate(data)
        data = replay()
        data['builds']['candidate']['binary_sha256'] = data['builds']['baseline']['binary_sha256']
        with self.assertRaisesRegex(ValueError, 'release build binding'):
            validate(data)

    def test_process_order_and_per_cycle_peer_work_are_independent(self):
        data = replay()
        data['runs'][1]['role'] = 'baseline'
        with self.assertRaisesRegex(ValueError, 'per-process workload'):
            validate(data)
        for index, key, value in [(0, 'peer_queries', 543), (1, 'peer_queries', 544),
                                  (1, 'hot_peer_calls', False), (0, 'hot_peer_calls', True)]:
            data = replay()
            data['runs'][index]['cycles'][0][key] = value
            with self.subTest(index=index, key=key), self.assertRaisesRegex(ValueError, 'peer-work difference'):
                validate(data)

    def test_resource_measurements_require_finite_numbers_and_real_counters(self):
        for key, value in [('rss_kib', True), ('churn_p99_us', float('inf'))]:
            data = replay()
            data['runs'][1]['cycles'][0][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'resource samples differ'):
                validate(data)
        for value in (float('nan'), float('inf'), True):
            data = replay()
            data['runs'][0]['background_samples'][0]['loadavg'][0] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'environment sample'):
                validate(data)

    def test_current_control_must_use_the_expected_binary_and_harness(self):
        data = replay()
        control = json.loads((CURRENT.folder / 'id-wrap-candidate-a.json').read_bytes())
        with self.assertRaisesRegex(ValueError, 'control binary'):
            validate_replay_control(control, data, 'baseline')
        control['source_commit'] = record()['source_commit']
        with self.assertRaisesRegex(ValueError, 'capture source'):
            validate_replay_control(control, data, 'candidate')

    def test_original_plan_and_results_must_bind_the_same_build_settings(self):
        data = replay()
        plan = json.loads((CURRENT.folder / 'plan.json').read_bytes())
        plan['builds']['candidate']['incremental'] = 0
        with self.assertRaisesRegex(ValueError, 'premeasurement plan'):
            validate_plan(plan, data)
        plan = json.loads((CURRENT.folder / 'plan.json').read_bytes())
        plan['runs'].append(data['runs'][0])
        with self.assertRaisesRegex(ValueError, 'premeasurement plan'):
            validate_plan(plan, data)

    def test_missing_pressure_cycle(self):
        data = record()
        data['runs'][1]['cycles'].pop()
        with self.assertRaisesRegex(ValueError, 'per-process workload differs'):
            validate(data, require_current=False)

    def test_candidate_refetch(self):
        data = record()
        data['runs'][1]['cycles'][0]['hot_peer_calls'] = 1
        with self.assertRaisesRegex(ValueError, 'expected peer-work difference changed'):
            validate(data, require_current=False)

    def test_invented_service_limit(self):
        data = record()
        data['method']['service_limits'] = {'p99_us': 1000}
        with self.assertRaisesRegex(ValueError, 'qualification limits differ'):
            validate(data, require_current=False)

    def test_omitted_background_samples(self):
        data = record()
        data['runs'][0]['background_samples'] = []
        with self.assertRaisesRegex(ValueError, 'resource samples missing'):
            validate(data, require_current=False)

    def test_unreproduced_id_overflow(self):
        data = json.loads((FOLDER / 'id-wrap-before-a.json').read_bytes())
        data.pop('error')
        with self.assertRaisesRegex(ValueError, 'failure was not reproduced'):
            validate_id_wrap(data, 'before')


if __name__ == '__main__':
    unittest.main()
