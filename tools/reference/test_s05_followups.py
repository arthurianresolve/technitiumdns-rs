"""Both entry points must run the same source-bound comparisons."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import errno
from io import StringIO
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

import runtime_source
import verify_s05_followups as followups


class FollowupTests(unittest.TestCase):
    def test_private_route_schedules_are_distinct(self):
        routes = [args for checker, _, *args in followups.CHECKS
                  if checker is followups.verify_private_ecs_routes]
        base = followups.ROOT / 'evidence/s05'
        self.assertEqual(routes, [[], [base / 'private-tcp-routes'],
                                  [base / 'private-additional-routes']])

    def test_integrated_failure_stops_but_diagnosis_keeps_the_failure(self):
        stale = SimpleNamespace(__name__='stale', verify=Mock(side_effect=ValueError('runtime changed')))
        later = SimpleNamespace(__name__='later', verify=Mock(return_value=0))
        route = followups.ROOT / 'evidence/s05/private-tcp-routes'
        checks = ((stale, 'first'), (later, 'second', route))
        with patch.object(followups, 'CHECKS', checks), redirect_stdout(StringIO()) as output:
            with self.assertRaisesRegex(ValueError, 'runtime changed'):
                followups.verify()
            later.verify.assert_not_called()
            self.assertEqual(followups.diagnose(), 1)
        later.verify.assert_called_once_with(route)
        self.assertIn('FAIL stale ValueError runtime changed', output.getvalue())
        self.assertIn('PASS later (private-tcp-routes)', output.getvalue())

    def test_signed_diagnosis_keeps_all_nine_checks_and_reports_failures(self):
        names = ['verify_denial_corpus', 'verify_denial_handoff', 'verify_insecure_child',
                 'verify_validation_lifetimes', 'verify_denial_bounds', 'verify_signed_stale_ttl',
                 'verify_signed_original', 'verify_signed_shapes', 'verify_integrated_bounds']
        subset = followups.DENIAL_CHECKS + followups.SIGNED_EXPIRY_CHECKS
        self.assertEqual([entry for entry in followups.CHECKS if entry in subset], list(subset))
        with ExitStack() as stack, redirect_stdout(StringIO()) as output:
            mocks = {checker.__name__: stack.enter_context(patch.object(checker, 'verify'))
                     for checker in dict.fromkeys(entry[0] for entry in followups.CHECKS)}
            mocks['verify_signed_original'].side_effect = ValueError('driver changed')
            self.assertEqual(followups.diagnose(signed_reference=True), 1)
        self.assertEqual([name for name, check in mocks.items() if check.called], names)
        for name in names:
            mocks[name].assert_called_once_with()
        self.assertIn('Signed reference subset (9 of ', output.getvalue())
        self.assertIn('FAIL verify_signed_original ValueError driver changed', output.getvalue())
        self.assertIn('8 passed, 1 failed', output.getvalue())

    def test_runtime_drift_checks_the_archive_and_continues_without_candidate_credit(self):
        route = followups.ROOT / 'evidence/s05/private-tcp-routes'
        recorded = {'crates': 'a' * 40}
        snapshot = dict(schema=1, objects=recorded)

        def compare(folder, *, require_current=True):
            runtime_source.validate_runtime_source(snapshot, followups.ROOT, 'capture',
                                                  require_current=require_current)
            return 0

        stale = SimpleNamespace(__name__='routes', verify=Mock(side_effect=compare))
        later = SimpleNamespace(__name__='later', verify=Mock(return_value=0))
        checks = ((stale, 'candidate results', route), (later, 'later results'))

        def objects(root, commit):
            return recorded if commit == 'capture' else {'crates': 'b' * 40}

        with patch.object(followups, 'CHECKS', checks), patch.object(runtime_source, 'objects', objects), \
                patch.object(runtime_source, 'runtime_objects', objects), \
                patch.object(runtime_source, 'same_release_runtime_source', return_value=False), \
                redirect_stdout(StringIO()) as output:
            with self.assertRaisesRegex(ValueError, 'S05 checks requiring requalification: 1'):
                followups.verify()
            self.assertEqual(followups.diagnose(), followups.STALE_EXIT)
        self.assertEqual(stale.verify.call_args_list, [call(route), call(route, require_current=False)] * 2)
        self.assertEqual(later.verify.call_count, 2)
        self.assertNotIn('candidate results', output.getvalue())
        self.assertIn('STALE routes (private-tcp-routes)', output.getvalue())
        self.assertIn('ARCHIVE PASS routes (private-tcp-routes)', output.getvalue())
        self.assertIn('1 passed, 0 failed, 1 stale', output.getvalue())

    def test_bad_archive_takes_precedence_over_stale_and_does_not_hide_later_checks(self):
        errors = [ValueError(followups.RUNTIME_DRIFT), ValueError('digest differs')]
        stale = SimpleNamespace(__name__='bad', verify=Mock(side_effect=errors))
        later = SimpleNamespace(__name__='later', verify=Mock(return_value=0))
        with patch.object(followups, 'CHECKS', ((stale, ''), (later, ''))), redirect_stdout(StringIO()) as output:
            self.assertEqual(followups.diagnose(), 1)
        self.assertIn('ARCHIVE FAIL bad ValueError digest differs', output.getvalue())
        self.assertNotIn('ARCHIVE PASS', output.getvalue())
        later.verify.assert_called_once_with()

    def test_invalid_snapshots_and_dirty_sources_never_fall_back(self):
        for error in ('runtime source snapshot differs from its commit',
                      'runtime source is dirty or has untracked source',
                      followups.RUNTIME_DRIFT + ' (invalid)'):
            checker = SimpleNamespace(__name__='invalid', verify=Mock(side_effect=ValueError(error)))
            with self.subTest(error=error), patch.object(followups, 'CHECKS', ((checker, ''),)), \
                    redirect_stdout(StringIO()):
                self.assertEqual(followups.diagnose(), 1)
                checker.verify.assert_called_once_with()

    def test_parallel_replay_preserves_order_and_archive_failure(self):
        # Use threads so the synthetic checkers and synchronization are shared.
        finished = Event()

        def first(*, require_current=True):
            if require_current:
                raise ValueError(followups.RUNTIME_DRIFT)
            if not finished.wait(timeout=5):
                raise AssertionError('second check did not run concurrently')
            raise ValueError('digest differs')

        checks = ((SimpleNamespace(__name__='first', verify=first), ''),
                  (SimpleNamespace(__name__='second', verify=finished.set), ''))
        with patch.object(followups, 'CHECKS', checks), \
                patch.object(followups, 'ProcessPoolExecutor', ThreadPoolExecutor), \
                redirect_stdout(StringIO()) as output:
            self.assertEqual(followups.main(['--jobs', '2']), 1)
        self.assertEqual(output.getvalue().splitlines(), [
            f'STALE first {followups.RUNTIME_DRIFT}',
            'ARCHIVE FAIL first ValueError digest differs',
            'PASS second',
            '1 passed, 1 failed',
        ])

    def test_pool_storage_exhaustion_runs_each_check_once_in_order(self):
        stale = SimpleNamespace(__name__='old', verify=Mock(side_effect=[ValueError(followups.RUNTIME_DRIFT), 0]))
        later = SimpleNamespace(__name__='later', verify=Mock(return_value=0))
        with (patch.object(followups, 'CHECKS', ((stale, ''), (later, ''))),
              patch.object(followups, 'ProcessPoolExecutor', side_effect=OSError(errno.ENOSPC, 'full')),
              redirect_stderr(StringIO()) as errors, redirect_stdout(StringIO()) as output):
            self.assertEqual(followups.diagnose(jobs=2), followups.STALE_EXIT)
        self.assertIn('serially', errors.getvalue())
        self.assertEqual(stale.verify.call_args_list, [call(), call(require_current=False)])
        later.verify.assert_called_once_with()
        self.assertEqual(output.getvalue().splitlines(), [
            f'STALE old {followups.RUNTIME_DRIFT}', 'ARCHIVE PASS old', 'PASS later',
            '1 passed, 0 failed, 1 stale (archive checks passed)',
        ])

    def test_pool_errors_other_than_storage_exhaustion_propagate(self):
        with patch.object(followups, 'ProcessPoolExecutor', side_effect=PermissionError(errno.EACCES, 'denied')):
            with self.assertRaises(PermissionError):
                list(followups._results([0], 2))

    def test_started_pool_never_retries_checks_on_storage_failure(self):
        with patch.object(followups, 'ProcessPoolExecutor') as pool, patch.object(followups, '_diagnose_one') as check:
            pool.return_value.__enter__.return_value.map.side_effect = OSError(errno.ENOSPC, 'full')
            with self.assertRaisesRegex(OSError, 'full'):
                list(followups._results([0], 2))
        check.assert_not_called()

    def test_serial_subset_avoids_pool_and_keeps_stale_exit(self):
        with ExitStack() as stack, redirect_stdout(StringIO()) as output:
            pool = stack.enter_context(patch.object(followups, 'ProcessPoolExecutor'))
            for checker, _ in followups.DENIAL_CHECKS + followups.SIGNED_EXPIRY_CHECKS:
                stack.enter_context(patch.object(checker, 'verify', side_effect=[
                    ValueError(followups.RUNTIME_DRIFT), 0]))
            self.assertEqual(followups.main(['--signed-reference', '--jobs', '1']), followups.STALE_EXIT)
        pool.assert_not_called()
        self.assertIn('0 passed, 0 failed, 9 stale (archive checks passed)', output.getvalue())

    def test_measured_zero_is_a_success_in_both_modes(self):
        checker = SimpleNamespace(__name__='zero', verify=Mock(return_value=0))
        with patch.object(followups, 'CHECKS', ((checker, 'observations'),)), redirect_stdout(StringIO()) as output:
            followups.verify()
            self.assertEqual(followups.diagnose(), 0)
        self.assertEqual(output.getvalue().splitlines(), ['0 observations', 'PASS zero', '1 passed, 0 failed'])


if __name__ == '__main__':
    unittest.main()
