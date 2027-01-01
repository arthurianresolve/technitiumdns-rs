"""Mutation controls for Q027 TTL, retry, cache ownership and operator reports."""

import copy
import json
import subprocess
import unittest
from unittest.mock import patch

from runtime_test_fixture import check_replay
from denial_replay import pinned
from stale_ttl_cases import ROOT, native_budget, original
import native_observer_build
import native_stock_build
from observe_s05_cache import POOL, PROBE, overlay
from verify_stale_ttl import (ARCHIVE, ARCHIVE_REPORT, ARCHIVE_REPORT_SHA, CURRENT_BUILDS,
                              ORIGINAL_SHA, REPORT, REPORT_SHA, SECOND, check_builds,
                              check_counters, check_original, validate, verify)


class NativeBudgetTests(unittest.TestCase):
    def test_only_held_work_can_use_a_busy_snapshot(self):
        busy = ['native_resource_budget version=4 quiescent=false workers_in_use=unavailable']
        self.assertEqual(native_budget(busy, quiescent=False)['workers_in_use'], 'unavailable')
        with self.assertRaisesRegex(ValueError, 'unstable cache'):
            native_budget(busy, quiescent=True)

    def test_current_schema_and_single_sample_required(self):
        for version in ('4', '5', '6', '7'):
            line = f'native_resource_budget version={version} quiescent=true cache_entries=0'
            self.assertEqual(native_budget([line], quiescent=True)['cache_entries'], '0')
        line = 'native_resource_budget version=7 quiescent=true cache_entries=0'
        for lines in ([], [line, line], [line.replace('version=7', 'version=3')],
                      [line.replace('quiescent=true', '')], [line + ' version=4'], [line + ' malformed']):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                native_budget(lines, quiescent=False)


class StaleTtlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = pinned(REPORT, REPORT_SHA)

    def test_current_source_paired_runs(self):
        expected = dict(processes=72, replies=240, peers=152, snapshots=156, ttl_changes=72,
                        compared=108, different=36)
        self.assertEqual(check_replay(self, verify, self.report), expected)
        with self.assertRaisesRegex(ValueError, 'mode must be boolean'):
            verify(require_current=0)

    def test_archived_report_is_only_valid_for_historical_replay(self):
        archived = pinned(ARCHIVE_REPORT, ARCHIVE_REPORT_SHA)
        self.assertEqual(validate(archived, require_current=False),
                         dict(processes=72, replies=240, peers=152, snapshots=156, ttl_changes=72))
        with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
            validate(archived, require_current=True)

    def test_current_resource_report_requires_native_v7_while_archives_replay(self):
        row = next(row for row in self.report['rows'] if row['profile']['resource_report'])
        with self.assertRaisesRegex(ValueError, 'requires native resource budget version 7'):
            check_counters(row, True, False, False, require_current=True)
        check_counters(row, True, False, False, require_current=False)

    def test_archived_current_capture_uses_its_pinned_observer_source(self):
        builds = json.loads(CURRENT_BUILDS.read_bytes())
        build_commit = builds['stock']['source_commit']
        expected = overlay(
            subprocess.check_output(['git', 'show', f'{build_commit}:{POOL}'],
                                    cwd=ROOT, text=True),
            subprocess.check_output(['git', 'show', f'{build_commit}:{PROBE}'],
                                    cwd=ROOT, text=True),
        ).encode()
        captured = {}

        def remember(root, observer, ordinary, rendered, *, current):
            captured.update(rendered=rendered, current=current)

        with patch.object(native_stock_build, 'validate'), \
                patch.object(native_observer_build, 'validate', side_effect=remember):
            check_builds(self.report, require_current=False)
        self.assertEqual(captured, {'rendered': expected, 'current': False})

    def reject(self, change, reason):
        report = copy.deepcopy(self.report)
        change(report)
        with self.assertRaisesRegex(ValueError, reason):
            validate(report, require_current=False)

    def reject_row(self, index, change, reason):
        self.reject(lambda report: change(report['rows'][index]), reason)

    def test_original_range_expiry_reset_and_zero_behavior(self):
        spec, _ = original()
        record = pinned(ARCHIVE.with_name('original.json.gz'), ORIGINAL_SHA)
        for index, change in (
            (0, lambda r: r['trials'][0].update(expired={})),
            (0, lambda r: r['trials'][1]['first'].update(ede=[])),
            (1, lambda r: r['trials'][2]['first']['records'][0].update(ttl=7)),
            (2, lambda r: r.update(processes=[r['processes'][0]] * 2)),
            (3, lambda r: r['provenance']['assemblies'].pop()),
            (4, lambda r: r['rejections'].pop()),
            (5, lambda r: r['rejections'][1].update(exit_code=1)),
        ):
            with self.subTest(index=index):
                candidate = copy.deepcopy(record)
                change(candidate['rows'][index]['result'])
                with self.assertRaises(ValueError):
                    check_original(candidate, spec)

    def test_source_roles_and_coverage(self):
        self.reject(lambda r: r['sources'].pop('tools/reference/capture_stale_ttl.py'), 'source binding')
        self.reject(lambda r: r['binaries'].update(stock=r['binaries']['observer']), 'daemon role')
        self.reject(lambda r: r['invalid']['stock'].update(exit_code=0), 'invalid TTL')
        self.reject(lambda r: r['rows'].pop(), 'trial coverage')
        self.reject_row(1, lambda r: r.update(pid=self.report['rows'][0]['pid']), 'trial identity')
        self.reject_row(2, lambda r: r.update(authority_sha256='0' * 64), 'local authority')
        self.reject_row(3, lambda r: r['profile']['limits'].update(stale_reply_ttl=7), 'trial identity')

    def test_only_stale_ttl_can_change(self):
        for index, phase, ttl in ((0, 'first', 10), (1, 'first', False), (2, 'prime', 7),
                                  (3, 'first', 30), (6, 'next', 7), (14, 'before_retry', 1),
                                  (16, 'recovery', 7), (16, 'warm', 7)):
            with self.subTest(index=index, phase=phase):
                self.reject_row(index, lambda r: r['replies'][phase]['records'][0].update(ttl=ttl), 'client TTL')
        self.reject_row(4, lambda r: r['replies']['first']['ede'][0].update(code=3), 'client TTL')
        self.reject_row(8, lambda r: r['replies']['next']['records'][0].update(address='192.0.2.1'), 'client TTL')

    def test_peer_order_and_deadlines(self):
        self.reject_row(0, lambda r: r['events'].pop(4), 'peer order')
        self.reject_row(12, lambda r: r['events'].reverse(), 'peer order')

        def early(row):
            for event in row['events'][5:]:
                event[1] -= SECOND // 10

        def late(row):
            for event in row['events'][9:]:
                event[1] += SECOND

        self.reject_row(0, early, 'stale wait')
        self.reject_row(16, late, 'retry deadline')

    def test_counters_and_resource_budget(self):
        self.reject_row(0, lambda r: r['initial'].update(requests=1), 'resolver counters')
        self.reject_row(2, lambda r: r['final'].update(cache_hits=True), 'resolver counters')
        self.reject_row(12, lambda r: r['final'].update(refresh_failures=0), 'resolver counters')
        self.reject_row(14, lambda r: r['final'].update(upstream_exchange_attempts=2), 'resolver counters')
        self.reject_row(36, lambda r: r['final']['budget'].update(cache_entries=0), 'resource charges')
        self.reject_row(36, lambda r: r['final']['budget'].update(cache_reserved_bytes=1125), 'resource charges')

    def test_cache_selection_and_worker_ownership(self):
        self.reject_row(18, lambda r: r['snapshots'][1].update(request_in_flight=False), 'refresh ownership')
        self.reject_row(22, lambda r: r['snapshots'][1]['entries'][0].update(ttl=30), 'retained state')
        self.reject_row(32, lambda r: r['snapshots'][4]['entries'][0].update(retry=False), 'retained state')
        self.reject_row(34, lambda r: r['snapshots'][-1].update(flight_count=1), 'refresh ownership')
        self.reject_row(35, lambda r: r['snapshots'].pop(), 'cache event sequence')
