"""The historical observer was committed after the daemon it measured."""

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from observe_stale_referral_cache import (
    CAPTURE, POOL, PROBE, READ_ANCHORS, ROOT, instrumented_source,
    reject_read_controls, verify_reads, verify_record, verify_rows,
)


class ObserverProvenanceTests(unittest.TestCase):
    def test_archived_observer_rejects_later_capture_script(self):
        evidence = ROOT / 'evidence/s05'
        archived = json.loads((evidence / 'resolver-stale-referral-cache-e61150d.json').read_bytes())
        newer = json.loads((evidence / 'resolver-stale-referral-cache-356b477.json').read_bytes())
        archived['observer_sources_sha256'][str(CAPTURE)] = newer['observer_sources_sha256'][str(CAPTURE)]
        with self.assertRaisesRegex(ValueError, 'committed observer source changed: ' + str(CAPTURE)):
            verify_record(archived, require_current=False,
                          observer_commit='0438c84d67497afbd896f894a9d33f807e7d791d')

    def test_nonhex_observer_log_digest(self):
        record = json.loads((ROOT / 'evidence/s05/resolver-stale-referral-cache-23bea84.json').read_bytes())
        record['runs'][0]['log_sha256'] = '-' * 64
        with self.assertRaisesRegex(ValueError, 'observer log digest'):
            verify_record(record, require_current=False)

    def test_referral_cannot_change_retained_entry_while_total_bytes_match(self):
        path = ROOT / 'evidence/s05/resolver-stale-referral-cache-356b477.json'
        snapshots = json.loads(path.read_bytes())['runs'][0]['snapshots']
        snapshots[1]['entries'][0]['charge'] += 1
        with self.assertRaisesRegex(ValueError, 'retained stale entry or charge differs'):
            verify_rows(snapshots)

    def test_publication_requires_integer_cache_counters(self):
        path = ROOT / 'evidence/s05/resolver-stale-referral-cache-356b477.json'
        snapshots = json.loads(path.read_bytes())['runs'][0]['snapshots']
        for field, value in [('entry_count', True), ('flight_count', False),
                             ('bytes', float(snapshots[1]['bytes']))]:
            with self.subTest(field=field):
                changed = copy.deepcopy(snapshots)
                changed[1][field] = value
                with self.assertRaisesRegex(ValueError, 'noninteger publication field'):
                    verify_rows(changed)

    def test_consistently_wrong_cache_key_in_both_publications(self):
        path = ROOT / 'evidence/s05/resolver-stale-referral-cache-356b477.json'
        snapshots = json.loads(path.read_bytes())['runs'][0]['snapshots']
        for field, value in [('ecs', '192.0.2.0/24'), ('need_signatures', False),
                             ('signatures_requested', False), ('validating', True)]:
            with self.subTest(field=field):
                changed = copy.deepcopy(snapshots)
                for row in changed:
                    row['entries'][0][field] = value
                with self.assertRaisesRegex(ValueError, 'unscoped cache entry differs'):
                    verify_rows(changed)

    def test_referral_cache_key_requires_boolean_fields(self):
        path = ROOT / 'evidence/s05/resolver-stale-referral-cache-356b477.json'
        snapshots = json.loads(path.read_bytes())['runs'][0]['snapshots']
        for field, value in [('need_signatures', 1), ('signatures_requested', 1),
                             ('validating', 0)]:
            with self.subTest(field=field):
                changed = copy.deepcopy(snapshots)
                changed[1]['entries'][0][field] = value
                with self.assertRaisesRegex(ValueError, 'retained stale entry or charge differs'):
                    verify_rows(changed)

    def test_stock_executable_cannot_supply_instrumented_reports(self):
        evidence = ROOT / 'evidence/s05'
        record = json.loads((evidence / 'resolver-stale-referral-cache-baad7c8.json').read_bytes())
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            stock = json.loads((evidence / record['reports'][2]['path']).read_bytes())
            stock_sha = stock['provenance']['daemon_executable_sha256']
            record['instrumented_daemon_sha256'] = stock_sha
            for index, metadata in enumerate(record['reports']):
                data = (evidence / metadata['path']).read_bytes()
                if index < 2:
                    report = json.loads(data)
                    report['provenance']['daemon_executable_sha256'] = stock_sha
                    data = json.dumps(report).encode()
                    metadata['sha256'] = hashlib.sha256(data).hexdigest()
                (directory / metadata['path']).write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'stock executable identified as observer'):
                verify_record(record, require_current=False, report_dir=directory)


class CachedReadTests(unittest.TestCase):
    def setUp(self):
        evidence = ROOT / 'evidence/s05'
        record = json.loads((evidence / 'resolver-stale-referral-cache-ea72324.json').read_bytes())
        self.publications = record['runs'][0]['snapshots']
        report = json.loads((evidence / record['reports'][0]['path']).read_bytes())
        self.result = report['result']
        # These are checker inputs, not executed read observations.
        self.reads = [dict(copy.deepcopy(self.publications[1]), stage=stage,
                           served_ttl=self.result[phase]['ttl'], cached=True,
                           selected_entry_matches=True)
                      for stage, phase in [('refresh-fallback', 'first'), ('retry-hit', 'next')]]

    def test_reads_require_the_retained_generation_and_all_controls_reject(self):
        verify_reads(self.reads, self.publications, self.result)
        reject_read_controls(self.reads, self.publications, self.result)
        for field, value in [('fresh', True), ('eligible', False), ('ecs', '192.0.2.0/24')]:
            with self.subTest(field=field):
                changed = copy.deepcopy(self.reads)
                changed[1]['entries'][0][field] = value
                with self.assertRaisesRegex(ValueError, 'retained entry changed'):
                    verify_reads(changed, self.publications, self.result)

    def test_both_reads_are_required_and_bound_to_the_actual_client_ttl(self):
        for rows in [None, [], self.reads[:1], self.reads[1:]]:
            with self.subTest(rows=rows), self.assertRaisesRegex(ValueError, 'missing or reordered'):
                verify_reads(rows, self.publications, self.result)
        for value in [True, float(self.reads[0]['served_ttl'])]:
            changed = copy.deepcopy(self.reads)
            changed[0]['served_ttl'] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'client TTL changed'):
                verify_reads(changed, self.publications, self.result)

    def test_read_counters_require_integers(self):
        for field, value in [('entry_count', True), ('flight_count', False),
                             ('bytes', float(self.reads[1]['bytes']))]:
            with self.subTest(field=field):
                changed = copy.deepcopy(self.reads)
                changed[1][field] = value
                with self.assertRaisesRegex(ValueError, 'noninteger publication field'):
                    verify_reads(changed, self.publications, self.result)

    def test_historical_read_overlay_still_matches_the_committed_digest(self):
        record = ROOT / 'evidence/s05/resolver-stale-referral-cache-b270ae2.json'
        verify_record(json.loads(record.read_bytes()), require_current=False)

    def test_overlay_fails_if_either_selection_point_moves(self):
        stock = (ROOT / POOL).read_bytes()
        probe = (ROOT / PROBE).read_bytes()
        overlay = instrumented_source(stock, probe, observe_reads=True).decode()
        self.assertEqual(overlay.count('entry.hit(limits)'), stock.count(b'entry.hit(limits)'))
        for stage, anchor in READ_ANCHORS.items():
            call = f'observe_stale_referral_read(&state, &key, limits, &hit, "{stage}");'
            self.assertEqual(overlay.count(call), 1)
            for replacement in ('', anchor * 2, anchor.replace('entry.hit(limits)', 'entry.hit()')):
                with self.subTest(stage=stage, replacement=replacement):
                    changed = stock.decode().replace(anchor, replacement, 1).encode()
                    with self.assertRaisesRegex(ValueError, f'{stage} point changed'):
                        instrumented_source(changed, probe, observe_reads=True)
