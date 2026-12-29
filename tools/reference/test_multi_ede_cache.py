"""Reject missing observations, invented cache state and the wrong source overlay."""

import copy
import json
import unittest
from unittest.mock import patch

from runtime_test_fixture import DESCRIPTOR_REPORTING, recorded_runtime
import observe_multi_ede_cache as cache
import replay_native_multi_ede_bound as wire
from observe_multi_ede_cache import FOLDER, PROBE, ROOT, RUNTIME, overlay, snapshots, validate, verify


class MultiEdeCacheTests(unittest.TestCase):
    def setUp(self):
        self.rows = [dict(pid=1234, phase=phase, name='oversized-ede.lab.example.',
                          rcode=None if phase == 'after-release' else 2,
                          entries=0, bytes=0, invalid_entries=0, invalid_bytes=0,
                          single_flights=0, multi_flights=0 if phase == 'after-release' else 1)
                     for phase in ('peer-complete', 'peer-complete', 'before-notify', 'after-release')]

    def test_completion_and_release(self):
        snapshots(self.rows, 1234)

    def test_published_stock_observer_comparison(self):
        self.assertEqual(verify(require_current=False), 4)

    @recorded_runtime(DESCRIPTOR_REPORTING, 'observe_multi_ede_cache', 'replay_native_multi_ede_bound')
    def test_current_cache_build(self):
        self.assertEqual(verify(), 4)
        with self.assertRaises(ValueError):
            validate(json.loads((FOLDER / 'multi-ede-cache.json').read_bytes()))
        with self.assertRaisesRegex(ValueError, 'mode must be boolean'):
            verify(require_current=0)

    @recorded_runtime(DESCRIPTOR_REPORTING, 'observe_multi_ede_cache', 'replay_native_multi_ede_bound')
    def test_current_replay_rejects_changed_wire_harness(self):
        real_sha = wire.sha

        def changed(path):
            if path.name == 'capture_native_multi_ede_bound.sh':
                return '0' * 64
            return real_sha(path)

        with patch.object(wire, 'sha', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'native multi-EDE source digest differs'):
                verify()
            self.assertEqual(verify(require_current=False), 4)

    @recorded_runtime(DESCRIPTOR_REPORTING, 'observe_multi_ede_cache', 'replay_native_multi_ede_bound')
    def test_current_replay_rejects_changed_cache_probe(self):
        real_sha = cache.sha

        def changed(path):
            return '0' * 64 if path == cache.ROOT / PROBE else real_sha(path)

        with patch.object(cache, 'sha', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'multi-EDE observation inputs changed'):
                verify()
            self.assertEqual(verify(require_current=False), 4)

    def test_direct_validation_requires_an_explicit_mode_and_schema(self):
        record = json.loads((FOLDER / 'multi-ede-cache.json').read_bytes())
        with self.assertRaisesRegex(ValueError, 'mode must be boolean'):
            validate(record, require_current=0)
        with self.assertRaisesRegex(ValueError, 'snapshot missing'):
            validate(dict(record, runtime_source=None), require_current=False)
        with self.assertRaisesRegex(ValueError, 'cache case differs'):
            validate(dict(record, schema=True), require_current=False)

    def test_report_and_build_identity_controls(self):
        baseline = json.loads((FOLDER / 'multi-ede-cache.json').read_bytes())
        def missing_repeat(record):
            record['runs'].pop()

        def wrong_overlay(record):
            record['overlay_sha256'] = '0' * 64

        def wrong_source(record):
            record['source_sha256'][str(PROBE)] = '0' * 64

        def wrong_features(record):
            record['build']['features'] = ['tdns-resolver/fixture-roots']

        def wrong_runtime(record):
            record['build']['runtime_objects']['crates'] = '0' * 40

        def stock_substitution(record):
            record['runs'][2] = copy.deepcopy(record['runs'][0])

        for mutate in (missing_repeat, wrong_overlay, wrong_source, wrong_features,
                       wrong_runtime, stock_substitution):
            with self.subTest(control=mutate.__name__):
                record = copy.deepcopy(baseline)
                mutate(record)
                with self.assertRaises(ValueError):
                    validate(record, require_current=False)

    def test_reject_incomplete_or_invented_observations(self):
        for field, value in (('pid', 1235), ('name', 'another.example.'), ('rcode', 0),
                             ('entries', 1), ('bytes', 40960), ('invalid_entries', 1),
                             ('invalid_bytes', 40960), ('single_flights', 1), ('multi_flights', 0),
                             ('entries', False), ('phase', 'warm')):
            with self.subTest(field=field, value=value):
                rows = copy.deepcopy(self.rows)
                rows[0][field] = value
                with self.assertRaises(ValueError):
                    snapshots(rows, 1234)
        with self.assertRaises(ValueError):
            snapshots([], 1234)
        with self.assertRaises(ValueError):
            snapshots(self.rows[:-1], 1234)
        self.rows[-1]['multi_flights'] = 1
        with self.assertRaises(ValueError):
            snapshots(self.rows, 1234)

    def test_overlay_requires_each_exact_anchor(self):
        source, probe = (ROOT / RUNTIME).read_text(), (ROOT / PROBE).read_text()
        observed = overlay(source, probe)
        self.assertIn('"peer-complete"', observed)
        self.assertIn('"before-notify"', observed)
        self.assertIn('"after-release"', observed)
        self.assertTrue(observed.endswith(probe))
        for anchor in ('this_flight.result.send_replace(Some(answer.map(Arc::new)));',
                       'pub async fn cache_entries', 'active.remove(&key);',
                       'let original = &this_flight.original_request;'):
            with self.subTest(anchor=anchor), self.assertRaises(ValueError):
                overlay(source.replace(anchor, 'changed_anchor'), probe)


if __name__ == '__main__':
    unittest.main()
