"""Reject altered coexistence, lifetime, partition and provenance observations."""

import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from runtime_test_fixture import verify_routes
from verify_zero_coexistence import (FOLDER, ROOT, load_spec, validate,
                                    rust_reports, validate_cache, validate_capture_environment,
                                    validate_build, validate_replies, verify)
from zero_coexist_case import ENVIRONMENT_REQUIREMENTS, resolve_capture_path
import native_observer_build
import native_stock_build
from observe_s05_cache import POOL, PROBE, overlay


class ZeroCoexistenceEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock = json.loads((FOLDER / 'stock.json').read_bytes())
        cls.observer = json.loads((FOLDER / 'observer.json').read_bytes())
        cls.spec = load_spec()

    def test_complete_paired_matrix(self):
        self.assertEqual(verify(require_current=False), 128)
        self.assertEqual(verify_routes(verify), 128)

    def test_archived_observer_overlay_uses_its_build_commit(self):
        captured = {}

        def remember(root, observer, ordinary, rendered, *, current):
            captured.update(rendered=rendered, current=current)

        build_commit = self.observer['build']['ordinary_build']['source_commit']
        expected = overlay(
            subprocess.check_output(['git', 'show', f'{build_commit}:{POOL}'], cwd=ROOT, text=True),
            subprocess.check_output(['git', 'show', f'{build_commit}:{PROBE}'], cwd=ROOT, text=True),
        ).encode()
        with patch.object(native_stock_build, 'validate'), \
                patch.object(native_observer_build, 'validate', side_effect=remember):
            validate_build(self.observer, 'observer', require_current=False)
        self.assertEqual(captured, {'rendered': expected, 'current': False})

    def test_capture_paths_are_absolute_before_child_workers_change_directory(self):
        relative = Path('.reference') / 'zero-coexist' / 'daemon'
        self.assertEqual(resolve_capture_path(relative), relative.resolve())
        self.assertTrue(resolve_capture_path(relative).is_absolute())

    def test_current_capture_binds_its_pinned_dependency_profile(self):
        commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        digests = {
            path: hashlib.sha256(subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT)).hexdigest()
            for path in ENVIRONMENT_REQUIREMENTS
        }
        record = dict(schema=2, source_commit=commit, environment_requirements_sha256=digests)
        validate_capture_environment(record, require_current=False)
        validate_capture_environment(record, require_current=True)
        with self.assertRaisesRegex(ValueError, 'dependency manifests differ'):
            validate_capture_environment({**record, 'environment_requirements_sha256': {}}, require_current=False)
        with self.assertRaisesRegex(ValueError, 'dependency manifests differ'):
            validate_capture_environment({key: value for key, value in record.items()
                                          if key != 'environment_requirements_sha256'}, require_current=False)
        legacy = dict(schema=1, source_commit=commit)
        validate_capture_environment(legacy, require_current=False)
        with self.assertRaisesRegex(ValueError, 'legacy zero-cap capture'):
            validate_capture_environment(legacy, require_current=True)

    def test_original_comparison_loader_checks_native_archive_digest(self):
        scratch = ROOT / '.reference'
        scratch.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='zero-coexist-test-', dir=scratch) as temporary:
            folder = Path(temporary)
            for name in ('inputs.json', 'stock.json', 'observer.json'):
                shutil.copyfile(FOLDER / name, folder / name)
            stock_path = folder / 'stock.json'
            stock = json.loads(stock_path.read_bytes())
            stock['results'][0]['anchor_sha256'] = '0' * 64
            stock_path.write_text(json.dumps(stock))
            with self.assertRaisesRegex(ValueError, 'native zero-cap coexistence observations changed'):
                rust_reports(folder, require_current=False)

    def test_profile_and_control_coverage(self):
        def missing_repeat(record):
            record['results'].pop()

        def duplicate_process(record):
            record['results'][1]['process'] = record['results'][0]['process']

        def missing_authority(record):
            record['results'][0]['authority']['peer_queries'] = 1

        def reused_namespace(record):
            record['results'][0]['namespace'] = record['results'][0]['outer_namespace']

        def wrong_build(record):
            record['daemon_sha256'] = '0' * 64

        for mutate in (missing_repeat, duplicate_process, missing_authority, reused_namespace, wrong_build):
            with self.subTest(control=mutate.__name__):
                record = copy.deepcopy(self.stock)
                mutate(record)
                with self.assertRaises(ValueError):
                    validate(record, 'stock', require_current=False)

    def test_client_and_peer_controls(self):
        baseline = next(row for row in self.stock['results'] if row['validating'])

        def wrong_answer(row):
            row['replies'][4]['address'] = self.spec['answers']['global']

        def wrong_zero_echo(row):
            row['replies'][5]['ecs']['source'] = 32

        def lost_validation(row):
            row['replies'][3]['ad'] = False

        def unverified_signature(row):
            row['replies'][3]['independently_verified_signature'] = False

        def invented_warm_query(row):
            row['replies'][3]['peer_queries'] += 1

        def zero_cap_disclosure(row):
            query = next(q for q in row['queries'] if q['ecs'] is not None)
            query['ecs_wire'] = query['ecs_wire'][:-2] + '18'

        def missing_trust_query(row):
            row['queries'].pop(0)

        for mutate in (wrong_answer, wrong_zero_echo, lost_validation, unverified_signature,
                       invented_warm_query, zero_cap_disclosure, missing_trust_query):
            with self.subTest(control=mutate.__name__):
                row = copy.deepcopy(baseline)
                mutate(row)
                with self.assertRaises(ValueError):
                    validate_replies(row, self.spec)

    def test_cache_controls(self):
        baseline = next(row for row in self.observer['results'] if row['expires'] == 'global')

        def missing_observations(row):
            row['snapshots'] = []

        def wrong_partition(row):
            selected = next(e for e in row['snapshots'][4]['entries'] if e['selected'])
            selected['network'] = '198.51.100.0/24'

        def expired_still_eligible(row):
            entry = next(e for e in row['snapshots'][6]['entries'] if not e['fresh'])
            entry['eligible'] = True

        def byte_accounting(row):
            row['snapshots'][2]['bytes'] += 1

        def scope_accounting(row):
            row['snapshots'][2]['scope_count'] += 1

        def unremoved_flight(row):
            row['snapshots'][7]['flight_count'] = 1

        for mutate in (missing_observations, wrong_partition, expired_still_eligible,
                       byte_accounting, scope_accounting, unremoved_flight):
            with self.subTest(control=mutate.__name__):
                row = copy.deepcopy(baseline)
                mutate(row)
                with self.assertRaises(ValueError):
                    validate_cache(row, self.spec)


if __name__ == '__main__':
    unittest.main()
