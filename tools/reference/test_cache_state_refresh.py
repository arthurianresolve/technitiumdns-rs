"""Reject forged build/worker evidence and changed published cache observations."""

import copy
from functools import partial
import hashlib
import json
import unittest
from unittest.mock import patch

from runtime_test_fixture import REQUALIFIED_EVIDENCE_FIXTURE, recorded_runtime
import runtime_source
import verify_cache_state_refresh as gate


class CacheStateRefreshTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(recorded_runtime(
            REQUALIFIED_EVIDENCE_FIXTURE, 'verify_cache_state_refresh', 'cache_state_refresh', 'native_stock_build',
            'replay_native_ecs_zero_boundaries',
            *(module.__name__ for module in gate.case.MODULES.values())))
        # The private ECS replay binds its default root when imported.
        private = gate.case.MODULES['ecs_private']
        cls.enterClassContext(patch.object(private, 'validate_report',
                                           partial(private.validate_report, root=private.ROOT)))
        cls.report = json.loads((gate.FOLDER / 'report.json').read_bytes())

    def test_recorded_report_and_group_cover_the_complete_matrix(self):
        self.assertEqual(gate.verify(), 13)

    def test_collection_rejects_moved_producer_before_launching_workers(self):
        with patch.object(gate.case, 'checked_build', return_value=self.report['build']), \
                patch.object(gate.case.previous, 'git', return_value='0' * 40), \
                patch.object(gate.case, 'collect_profiles') as launch:
            with self.assertRaisesRegex(ValueError, 'producer moved'):
                gate.case.collect(gate.FOLDER, 1)
            launch.assert_not_called()

    def test_metadata_mutations_reach_their_declared_guards(self):
        changes = [
            (('schema',), True, 'schema or scope'),
            (('scope', 'validation'), 0, 'schema or scope'),
            (('scope', 'representative_load'), True, 'schema or scope'),
            (('scope', 'accepted_mcdc_pairs'), 1, 'schema or scope'),
            (('scope', 'independent_review'), 'approved', 'schema or scope'),
            (('build', 'source_sha256', gate.case.SELF), '0' * 64, 'source manifest'),
            (('build', 'observer', 'binary_sha256'), self.report['build']['stock']['binary_sha256'], 'observer build identity'),
            (('build', 'observer', 'project_artifacts', 0, 'fresh'), 0, 'observer build identity'),
            (('runs', 0, 'suite'), 'ecs_private', 'trial schedule'),
            (('runs', 0, 'exit_code'), True, 'execution witness'),
            (('runs', 0, 'execution', 'pid'), 0, 'execution witness'),
            (('runs', 0, 'published_report_sha256'), '0' * 64, 'typed report digest'),
            (('runs', 2, 'snapshots', 0, 'bytes'), self.report['runs'][2]['snapshots'][0]['bytes'] + 1, 'accounting'),
        ]
        for path, value, reason in changes:
            changed = copy.deepcopy(self.report); cell = changed
            for part in path[:-1]: cell = cell[part]
            cell[path[-1]] = value
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, reason): gate.validate(changed)

    def test_rehashed_packet_answer_still_fails_independent_semantic_check(self):
        changed = copy.deepcopy(self.report); first = changed['runs'][0]
        first['report']['result']['wire']['client_replies'][0]['sections'][0][0]['data_hex'] = 'c0000263'
        first['published_report_sha256'] = hashlib.sha256((json.dumps(first['report'], indent=2) + '\n').encode()).hexdigest()
        with self.assertRaisesRegex(ValueError, 'answer changed'): gate.validate(changed)

    def test_execution_identity_cannot_be_borrowed_between_repetitions(self):
        changed = copy.deepcopy(self.report)
        changed['runs'][1]['execution'] = changed['runs'][0]['execution']
        with self.assertRaisesRegex(ValueError, 'process identity reused'): gate.validate(changed)

    def test_default_current_binding_and_archive_boundary_remain_distinct(self):
        actual = runtime_source.runtime_objects

        def altered(root, ref):
            result = actual(root, ref)
            return dict(result, crates='0' * 40) if ref == 'HEAD' else result

        with patch.object(runtime_source, 'runtime_objects', side_effect=altered):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current'):
                gate.validate(self.report)
            self.assertEqual(gate.validate(self.report, current=False), 13)
        for mode in (0, 1, None, 'false'):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, 'mode must be boolean'):
                gate.validate(self.report, current=mode)


if __name__ == '__main__':
    unittest.main()
