"""The aggregate driver preserves phase order, provenance handoffs and failures."""

from contextlib import ExitStack, redirect_stdout
from io import StringIO
import gzip
import hashlib
import importlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
importlib.import_module('s03_source_syntax')

import s03_cohort
import verify_evidence
import verify_feed_decisions
import evidence_checks.current as current_checks


SECTIONS = (
    'current', 'foundation', 'policy', 'cache_denials', 'ecs_privacy',
    'wire_fallbacks', 'sharing', 'stale', 'validation', 'signed_stale',
    'views_ecs', 'forwarding', 'dnssec', 'authority', 'followups',
)


class VerifyEvidenceTests(unittest.TestCase):
    def replay(self, failing=None):
        calls = []
        core, blocking, forwarding = object(), object(), object()
        expected, reply, validation = object(), object(), object()
        results = {'policy': (core, blocking, forwarding),
                   'sharing': (expected, reply), 'validation': validation}

        def section(name):
            def verify(*args, **kwargs):
                calls.append((name, args, kwargs))
                if name == failing:
                    raise ValueError(f'{name} rejected the evidence')
                return results.get(name)
            return SimpleNamespace(verify=verify)

        package = SimpleNamespace(**{name: section(name) for name in SECTIONS[:-1]})
        followups = section('followups')
        followups.diagnose = lambda: followups.verify() or 0
        periodic = SimpleNamespace(PERIODIC=object(), source_inputs_current=lambda folder: True)
        feed = SimpleNamespace(current_source_matches=lambda root, report: True)
        modules = {'evidence_checks': package, 'verify_s05_followups': followups,
                   'verify_feed_periodic_edits': periodic, 'verify_feed_decisions': feed}
        with patch.dict(sys.modules, modules):
            if failing:
                with self.assertRaisesRegex(ValueError, f'{failing} rejected the evidence'):
                    verify_evidence.main(['--comparisons-only'])
            else:
                self.assertEqual(verify_evidence.main(['--comparisons-only']), 0)
        return calls, {
            'sharing': (core, blocking, forwarding),
            'stale': (expected, reply),
            'validation': (expected,),
            'signed_stale': (validation,),
        }

    def test_deferred_requalification_is_returned_after_all_comparisons(self):
        cases = ((3, True, True), (0, False, True), (0, True, False), (0, True, True))
        for current_status, periodic_current, feed_current in cases:
            calls = []
            core, blocking, forwarding = object(), object(), object()
            expected, reply, validation = object(), object(), object()
            results = {
                'current': current_status,
                'policy': (core, blocking, forwarding),
                'sharing': (expected, reply),
                'validation': validation,
            }

            def section(name):
                def verify(*args, **kwargs):
                    calls.append(name)
                    return results.get(name)
                return SimpleNamespace(verify=verify)

            package = SimpleNamespace(**{name: section(name) for name in SECTIONS[:-1]})
            followups = section('followups')
            followups.diagnose = lambda: followups.verify() or 0
            periodic = SimpleNamespace(
                PERIODIC=object(), source_inputs_current=lambda folder: periodic_current)
            feed = SimpleNamespace(current_source_matches=lambda root, report: feed_current)
            modules = {'evidence_checks': package, 'verify_s05_followups': followups,
                       'verify_feed_periodic_edits': periodic, 'verify_feed_decisions': feed}
            with self.subTest(current_status=current_status, periodic_current=periodic_current), \
                    patch.dict(sys.modules, modules):
                expected = 0 if current_status == 0 and periodic_current and feed_current else 3
                self.assertEqual(verify_evidence.main(['--comparisons-only']), expected)
            self.assertEqual(calls, list(SECTIONS))

    def test_comparison_cli_preserves_stale_followup_status(self):
        core, blocking, forwarding = object(), object(), object()
        expected, reply, validation = object(), object(), object()
        results = {
            'policy': (core, blocking, forwarding),
            'sharing': (expected, reply),
            'validation': validation,
        }

        def section(name):
            return SimpleNamespace(verify=lambda *args, **kwargs: results.get(name))

        package = SimpleNamespace(**{name: section(name) for name in SECTIONS[:-1]})
        followups = section('followups')
        followups.diagnose = lambda: 3
        periodic = SimpleNamespace(PERIODIC=object(), source_inputs_current=lambda folder: True)
        feed = SimpleNamespace(current_source_matches=lambda root, report: True)
        modules = {'evidence_checks': package, 'verify_s05_followups': followups,
                   'verify_feed_periodic_edits': periodic, 'verify_feed_decisions': feed}
        with patch.dict(sys.modules, modules):
            self.assertEqual(verify_evidence.main(['--comparisons-only']), 3)

    def test_current_section_withholds_pass_until_the_full_integrated_matrix_is_replayed(self):
        checkers = (
            'verify_q046_current', 'verify_q046_quiescence_record', 'verify_s03_refresh_inventory',
            'verify_s03_release_scope_mapping',
            'verify_s03_mapping_dispositions', 'verify_ecs_maximum_copies',
            'verify_s03_client_admission_cli', 'verify_s03_listener_socket',
            'verify_quiescence_copies', 'verify_s03_http_physical',
            'verify_native_waiter_lifecycle',
        )
        for complete, expected in ((False, 3), (True, 0)):
            integrated = {'source_requalification': {'full_process_matrix_replayed': complete}}
            with self.subTest(complete=complete), ExitStack() as stack:
                for checker in checkers:
                    result = True if checker == 'verify_native_waiter_lifecycle' else {}
                    stack.enter_context(patch.object(current_checks, checker, return_value=result))
                stack.enter_context(patch.object(current_checks, 'verify_s03_harness', return_value=True))
                stack.enter_context(patch.object(current_checks, 'verify_waiter_retry', return_value=True))
                stack.enter_context(patch.object(current_checks, 'verify_runtime_campaign', return_value=True))
                stack.enter_context(patch.object(current_checks, 'verify_integrated_forwarder',
                                                 return_value=integrated))
                run = stack.enter_context(patch.object(current_checks.subprocess, 'run'))
                with redirect_stdout(StringIO()):
                    self.assertEqual(current_checks.verify(), expected)
                self.assertEqual(run.call_count, 6)

    def test_native_waiter_replay_reports_source_requalification_without_claiming_currency(self):
        evidence = current_checks.native_waiter_lifecycle_evidence
        for is_current in (False, True):
            with self.subTest(is_current=is_current), ExitStack() as stack:
                stack.enter_context(patch.object(current_checks, 'same_runtime_source', return_value=is_current))
                replay = stack.enter_context(patch.object(evidence, 'verify', return_value=26))
                with redirect_stdout(StringIO()):
                    result = current_checks.verify_native_waiter_lifecycle()
                self.assertEqual(result, is_current)
                replay.assert_called_once_with(require_current=is_current)

    def test_all_comparisons_keep_order_and_pass_checked_provenance(self):
        calls, arguments = self.replay()
        self.assertEqual([name for name, _, _ in calls], list(SECTIONS))
        for name, args, kwargs in calls:
            self.assertEqual(args, arguments.get(name, ()), name)
            expected_kwargs = {'require_current_feed': False} if name == 'policy' else {}
            self.assertEqual(kwargs, expected_kwargs, name)

    def test_each_rejection_stops_later_comparisons_and_final_freshness_check(self):
        for index, name in enumerate(SECTIONS):
            with self.subTest(section=name):
                calls, _ = self.replay(failing=name)
                self.assertEqual([section for section, _, _ in calls], list(SECTIONS[:index + 1]))

    def test_no_arguments_uses_the_existing_two_phase_runner(self):
        with patch('evidence_runner.verify_in_phases', return_value=7) as run, \
                patch.object(verify_evidence, 'verify') as compare:
            self.assertEqual(verify_evidence.main([]), 7)
        run.assert_called_once_with(Path(verify_evidence.__file__))
        compare.assert_not_called()

    def test_invalid_arguments_are_rejected_before_loading_comparisons(self):
        for args in (['--unknown'], ['--comparisons-only', 'extra']):
            with self.subTest(args=args), patch.object(verify_evidence, 'verify') as compare:
                with self.assertRaisesRegex(SystemExit, r'usage: verify_evidence.py \[--comparisons-only\]'):
                    verify_evidence.main(args)
                compare.assert_not_called()

    def test_import_does_not_load_or_execute_comparison_sections(self):
        folder = Path(__file__).resolve().parent
        code = ("import sys\nsys.path.insert(0, sys.argv[1])\nimport verify_evidence\n"
                "if {'evidence_checks', 'evidence_runner'} & sys.modules.keys():\n"
                "    raise RuntimeError('import loaded the verification phases')\n")
        result = subprocess.run([sys.executable, '-B', '-c', code, str(folder)],
                                capture_output=True, text=True, check=False)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))


class FeedInventorySelectionTests(unittest.TestCase):
    def test_selects_current_inventory_then_digest_pinned_history(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary) / 'repository'
            current_path = root / 'evidence/s03/current-refresh/inventory.json.gz'
            historical_path = root / 'evidence/s03/archive/inventory.json.gz'
            current_path.parent.mkdir(parents=True)
            historical_path.parent.mkdir(parents=True)

            def inventory(binary):
                return gzip.compress(json.dumps({'build': {'binary_sha256': binary}}).encode())

            current_path.write_bytes(inventory('current-daemon'))
            historical_bytes = inventory('historical-daemon')
            historical_path.write_bytes(historical_bytes)
            historical_digest = hashlib.sha256(historical_bytes).hexdigest()

            with patch.object(s03_cohort, 'ROOT', root), \
                    patch.object(s03_cohort, 'INVENTORY', current_path), \
                    patch.object(verify_feed_decisions, 'HISTORICAL_INVENTORIES',
                                 {'archive': historical_digest}):
                selected_current, current = verify_feed_decisions.inventory_for_binary(
                    root, 'current-daemon')
                selected_historical, historical = verify_feed_decisions.inventory_for_binary(
                    root, 'historical-daemon')
                self.assertEqual(selected_current, current_path)
                self.assertEqual(current['build']['binary_sha256'], 'current-daemon')
                self.assertEqual(selected_historical, historical_path)
                self.assertEqual(historical['build']['binary_sha256'], 'historical-daemon')
                with self.assertRaisesRegex(ValueError, 'no pinned S03 inventory'):
                    verify_feed_decisions.inventory_for_binary(root, 'unrecognized-daemon')

                historical_path.write_bytes(inventory('ta