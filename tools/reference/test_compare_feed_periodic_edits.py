"""Protect the original periodic-edit observer and the explicit hourly boundary."""

import copy
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from compare_feed_periodic_edits import validate_run
import verify_feed_periodic_edits as publication


class PeriodicEditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = {mode: json.loads((publication.MANUAL / f'{mode}-1.json').read_bytes())
                    for mode in ('parser', 'parser-aba', 'disabled', 'enabled-aba', 'unchanged')}

    def reject(self, mutate, reason, mode='parser'):
        run = copy.deepcopy(self.runs[mode])
        mutate(run)
        with self.assertRaisesRegex(ValueError, reason):
            validate_run(run, trigger='manual-control')

    def test_all_controls_match_the_prior_common_original_observations(self):
        result = publication.verify(trigger='manual-control', require_current=False)
        self.assertEqual(result['observations'], 10)
        self.assertEqual(result['original_processes'], 20)
        self.assertEqual(result['settings_readbacks'], 136)
        self.assertEqual(result['http_requests'], 100)
        self.assertEqual(result['common_original_comparison']['common_settings_readbacks'], 126)
        self.assertIs(result['hourly_credit'], False)
        self.assertEqual(result['independent_review'], 'pending')

    def test_controls_cannot_be_requested_as_an_hourly_publication(self):
        with self.assertRaisesRegex(ValueError, 'publication manifest differs'):
            publication.verify(publication.MANUAL, trigger='periodic')

    def test_manual_trigger_cannot_be_relabelled_as_periodic(self):
        run = copy.deepcopy(self.runs['parser'])
        run.update(trigger='periodic', periodic_wait_ms=3600000)
        with self.assertRaisesRegex(ValueError, 'hourly snapshot boundary'):
            validate_run(run, trigger='periodic')

    def test_incomplete_checkpoints_cannot_count_as_completed_runs(self):
        self.reject(lambda r: r.update(state='incomplete'), 'completed identity')

    def test_boolean_schema_cannot_count_as_version_one(self):
        self.reject(lambda r: r.update(schema=True), 'completed identity')

    def test_initial_timer_must_not_be_a_manual_fetch(self):
        self.reject(lambda r: r.update(initial_trigger='force refresh'), 'initial timer')

    def test_startup_wait_cannot_be_an_unmeasured_zero(self):
        self.reject(lambda r: r.update(initial_timer_wait_ms=0), 'initial timer')

    def test_isolation_is_required(self):
        self.reject(lambda r: r.update(namespace=r['outer_namespace']), 'isolation')

    def test_fresh_restart_is_required(self):
        self.reject(lambda r: r['processes'][1].update(pid=r['processes'][0]['pid']), 'process reused')

    def test_pinned_original_assemblies_are_required(self):
        self.reject(lambda r: r['processes'][0]['assemblies'][0].update(sha256='0' * 64),
                    'reference build differs')

    def test_held_response_cannot_publish_newer_membership_early(self):
        self.reject(lambda r: r['steps'][3].update(blocked=['current', 'canary']), 'blocked membership')

    def test_independent_canary_must_remain_enabled(self):
        self.reject(lambda r: r['steps'][3].update(canary_configured=False), 'enabled/canary')

    def test_original_late_overwrite_must_not_be_replaced_by_the_intended_rust_policy(self):
        def mutate(run):
            step = next(s for s in run['steps'] if s['allowed'] == ['obsolete'])
            step['allowed'] = ['current']
        self.reject(mutate, 'allow membership')

    def test_cache_identity_is_independent_of_live_membership(self):
        self.reject(lambda r: r['steps'][-1]['cache']['subject'].update(sha256='0' * 64),
                    'accepted cache or validator')

    def test_restart_validator_cannot_be_lost(self):
        self.reject(lambda r: r['steps'][-1]['cache']['subject'].update(modified=''),
                    'accepted cache or validator')

    def test_wall_clock_mutation_is_not_elapsed_observation(self):
        self.reject(lambda r: r['steps'][3].update(utc_now=r['steps'][0]['utc_now']),
                    'UTC and monotonic elapsed disagree')

    def test_manual_control_has_no_hourly_wait_measurement(self):
        self.reject(lambda r: r.update(periodic_wait_ms=3600000), 'cannot claim an hourly wait')

    def test_original_warm_aggregate_clock_stays_distinct_from_publication_time(self):
        self.reject(lambda r: r['steps'][-3].update(last_updated_on_utc=r['steps'][1]['last_updated_on_utc']),
                    'warm aggregate clock reset')

    def test_readiness_counter_cannot_hide_startup_http(self):
        self.reject(lambda r: r['restart_peer_counts'].update(ready=r['restart_peer_counts']['ready'] + 1),
                    'restart HTTP boundary')

    def test_removed_http_work_is_not_a_measured_zero(self):
        self.reject(lambda r: r['peer_requests'].pop(), 'HTTP readback counts')

    def test_identical_settings_cannot_add_a_subject_fetch(self):
        def mutate(run):
            run['peer_requests'].append(dict(source='subject', validators=[]))
            run['steps'][-1]['peer_request_count'] += 1
        self.reject(mutate, 'per-source HTTP sequence', mode='unchanged')

    def test_normalized_observation_bytes_are_frozen(self):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary) / 'cohort'
            shutil.copytree(publication.MANUAL, folder)
            (folder / 'parser-1.json').write_text('{}\n')
            with self.assertRaisesRegex(ValueError, 'observation or completed execution'):
                publication.verify(folder, trigger='manual-control', require_current=False)

    def test_historical_replay_does_not_grant_current_input_credit(self):
        for folder, trigger in ((publication.MANUAL, 'manual-control'),
                                (publication.PERIODIC, 'periodic')):
            with self.subTest(trigger=trigger):
                historical = publication.verify(folder, trigger=trigger, require_current=False)
                if publication.source_inputs_current(folder):
                    self.assertEqual(publication.verify(folder, trigger=trigger), historical)
                else:
                    with self.assertRaisesRegex(ValueError, 'input changed after publication'):
                        publication.verify(folder, trigger=trigger)


class HourlyPublicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        manifest = json.loads((publication.PERIODIC / 'manifest.json').read_bytes())
        cls.runs = [(row, json.loads((publication.PERIODIC / row['output']).read_bytes()))
                    for row in manifest['execution']['executions']]

    def reject(self, mutate, reason):
        run = copy.deepcopy(self.runs[0][1])
        mutate(run)
        with self.assertRaisesRegex(ValueError, reason):
            validate_run(run, trigger='periodic')

    def test_ten_real_hourly_trials_match_the_precommitted_model_and_manual_controls(self):
        result = publication.verify(trigger='periodic', require_current=False)
        self.assertEqual((result['observations'], result['original_processes']), (10, 20))
        self.assertEqual((result['settings_readbacks'], result['http_requests']), (726, 100))
        self.assertEqual(result['common_manual_comparison']['common_settings_readbacks'], 136)
        self.assertEqual(result['common_manual_comparison']['waiting_readbacks'], 600)
        self.assertEqual(result['periodic_wait_ms'], dict(minimum=3599998, maximum=3600011))
        self.assertIs(result['hourly_credit'], True)
        self.assertEqual(result['independent_review'], 'pending')

    def test_hourly_observations_cannot_be_relabelled_as_manual_controls(self):
        run = copy.deepcopy(self.runs[0][1])
        run.update(trigger='manual-control', periodic_wait_ms=None)
        with self.assertRaisesRegex(ValueError, 'manual observer boundary'):
            validate_run(run, trigger='manual-control')

    def test_short_control_cannot_receive_hourly_credit(self):
        self.reject(lambda r: r.update(periodic_wait_ms=5000), 'real elapsed hour missing')

    def test_elapsed_wait_must_bind_to_the_observed_checkpoint(self):
        self.reject(lambda r: r.update(periodic_wait_ms=r['periodic_wait_ms'] + 200), 'hourly wait binding')

    def test_waiting_aggregate_clock_cannot_advance(self):
        self.reject(lambda r: r['steps'][3].update(last_updated_on_utc=r['steps'][-1]['last_updated_on_utc']),
                    'waiting aggregate clock advanced')

    def test_waiting_rules_cannot_publish_before_the_response(self):
        self.reject(lambda r: r['steps'][3].update(blocked=['current', 'canary']), 'blocked membership')

    def test_waiting_cache_cannot_publish_before_the_response(self):
        self.reject(lambda r: r['steps'][3]['cache']['subject'].update(sha256='0' * 64),
                    'accepted cache or validator')

    def test_periodic_trigger_requires_its_own_timer_identity(self):
        self.reject(lambda r: r.update(initial_trigger='force refresh'), 'initial timer')

    def test_waiting_http_cannot_be_hidden_by_later_correct_totals(self):
        runs = copy.deepcopy(self.runs)
        runs[0][1]['steps'][3]['peer_request_count'] = 3
        with self.assertRaisesRegex(ValueError, 'HTTP work occurred before expiry'):
            publication.periodic_controls(runs, set())

    def test_common_state_comparison_keeps_both_trigger_commands(self):
        runs = copy.deepcopy(self.runs)
        runs[0][1]['steps'][2]['command'] = 'refresh'
        with self.assertRaisesRegex(ValueError, 'distinct trigger commands'):
            publication.periodic_controls(runs, set())

    def test_common_state_comparison_rejects_an_unsupported_disable_bound(self):
        runs = copy.deepcopy(self.runs)
        run = next(run for row, run in runs if row['mode'] == 'disabled')
        step = next(step for step in run['steps'] if step['command'] == 'disabled')
        step['blocked'] = []
        with self.assertRaisesRegex(ValueError, 'common control blocked membership'):
            publication.periodic_controls(runs, set())

    def test_hourly_processes_cannot_reuse_manual_control_processes(self):
        manual = json.loads((publication.MANUAL / self.runs[0][0]['output']).read_bytes())
        with self.assertRaisesRegex(ValueError, 'processes reused manual controls'):
            publication.periodic_controls(self.runs, {manual['processes'][0]['pid']})

    def test_hourly_publication_bytes_remain_frozen(self):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary) / 'cohort'
            shutil.copytree(publication.PERIODIC, folder)
            (folder / 'parser-1.json').write_text('{}\n')
            with self.assertRaisesRegex(ValueError, 'observation or completed execution'):
                publication.verify(folder, trigger='periodic', require_current=False)


if __name__ == '__main__':
    unittest.main()
