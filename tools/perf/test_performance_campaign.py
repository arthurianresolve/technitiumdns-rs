"""Q042 plan checks reject target qualification without the required evidence."""

import copy
import json
import shutil
import tempfile
from pathlib import Path
import unittest

from verify_performance_campaign import DEFAULT_PLAN, ROOT, WARM_CACHE, verify, verify_warm_cache


class PerformanceCampaignTests(unittest.TestCase):
    def setUp(self):
        self.plan = json.loads(DEFAULT_PLAN.read_text())

    def test_historical_and_target_scopes_remain_distinct(self):
        result = verify(self.plan)
        self.assertEqual(result['historical_campaign'], 'diagnostic-only')
        self.assertEqual(result['comparative_profile'], 'unmeasured')
        self.assertEqual(result['target_host_campaign'], 'unqualified')
        self.assertEqual(result['target_qualification_credit'], 0)
        self.assertEqual(result['missing_target_inputs'], 6)
        self.assertEqual(result['warm_cache_replies'], 4000)
        self.assertEqual(result['repeated_warm_cache_replies'], 12000)
        self.assertEqual(result['q042_loopback_replies'], 325350)

    def test_reference_proposal_and_loopback_records_are_pinned(self):
        changed = copy.deepcopy(self.plan)
        changed['reference_profile']['limits']['warm_qps'] -= 1
        with self.assertRaisesRegex(ValueError, 'reference proposal changed'):
            verify(changed)
        for label in ('refactor.json', 'held-a.json', 'controls.json', 'udp/build-environment.json'):
            changed = copy.deepcopy(self.plan)
            changed['historical_shared_host_campaign']['evidence'].remove(f'evidence/s15/q042-fd337d68/{label}')
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'missing from plan'):
                verify(changed)

    def test_all_receiver_trials_must_remain_visible(self):
        for receiver in ('shards', 'compact', 'grouped64'):
            changed = copy.deepcopy(self.plan)
            changed['historical_shared_host_campaign']['evidence'].remove(
                f'evidence/s03/udp-{receiver}-evaluation/README.md')
            with self.subTest(receiver=receiver), self.assertRaisesRegex(ValueError, 'missing from plan'):
                verify(changed)

    def test_both_warm_cache_campaigns_must_be_registered(self):
        for name in WARM_CACHE:
            changed = copy.deepcopy(self.plan)
            changed['historical_shared_host_campaign']['evidence'].remove(f'evidence/s15/{name}/README.md')
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'missing from plan'):
                verify(changed)

    def test_build_repetitions_and_failed_peer_injection_are_pinned(self):
        for name, digest in WARM_CACHE.items():
            source = ROOT / 'evidence/s15' / name
            with tempfile.TemporaryDirectory() as work:
                folder = shutil.copytree(source, Path(work) / name)
                for filename in ('run-a.json', 'run-b.json', 'build-environment.json', 'negative-control.txt'):
                    with self.subTest(name=name, file=filename):
                        (folder / filename).write_text('{}')
                        with self.assertRaisesRegex(ValueError, 'evidence changed'):
                            verify_warm_cache(folder, digest)
                        shutil.copyfile(source / filename, folder / filename)

    def test_shared_host_scope_cannot_be_substituted_for_target_hardware(self):
        changed = copy.deepcopy(self.plan)
        changed['target_host_campaign']['environment_scope'] = 'shared-host-loopback-diagnostic'
        with self.assertRaisesRegex(ValueError, 'cannot be qualified by shared-host data'):
            verify(changed)

    def test_missing_target_inputs_and_results_cannot_claim_qualification(self):
        changed = copy.deepcopy(self.plan)
        changed['target_host_campaign']['status'] = 'qualified'
        changed['target_host_campaign']['results'] = {'throughput': 1_000_000}
        with self.assertRaisesRegex(ValueError, 'cannot be qualified by shared-host data'):
            verify(changed)

    def test_predeclared_protocol_cannot_drop_or_reorder_pairs(self):
        for change in (lambda p: p['first_in_pair'].pop(),
                       lambda p: p['first_in_pair'].reverse(),
                       lambda p: p['loss_accounting'].update(maximum_observer_loss=1),
                       lambda p: p['warm_controls'].update(peer_delta_per_sample=False),
                       lambda p: p['phases'][1].update(seconds=1)):
            changed = copy.deepcopy(self.plan)
            change(changed['target_run_protocol'])
            with self.assertRaisesRegex(ValueError, 'paired protocol'):
                verify(changed)

    def test_comparative_screen_cannot_claim_evidence_or_change_the_schedule(self):
        for change in (lambda p: p.update(status='qualified'), lambda p: p['first_in_pair'].pop(),
                       lambda p: p.update(sustained_seconds=60),
                       lambda p: p['uncertainty'].update(one_based_order_statistics=[3, 10])):
            changed = copy.deepcopy(self.plan)
            change(changed['comparative_profile'])
            with self.assertRaisesRegex(ValueError, 'comparative protocol'):
                verify(changed)

    def test_missing_fields_or_boolean_substitution_cannot_pass_as_zero(self):
        for change in (lambda p: p['target_host_campaign'].pop('results'),
                       lambda p: p['target_host_campaign']['missing_inputs'].pop(),
                       lambda p: p['acceptance_gate'].update(additional_loss_allowed_per_pair=False)):
            changed = copy.deepcopy(self.plan)
            change(changed)
            with self.assertRaises(ValueError):
                verify(changed)

    def test_missing_historical_report_is_rejected(self):
        changed = copy.deepcopy(self.plan)
        changed['historical_shared_host_campaign']['evidence'][0] = 'evidence/missing.json'
        with self.assertRaisesRegex(ValueError, 'historical evidence is missing'):
            verify(changed)


if __name__ == '__main__':
    unittest.main()
