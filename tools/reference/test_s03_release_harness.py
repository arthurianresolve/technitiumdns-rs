"""Exercise source relocation and reject ambiguous release-harness mappings."""

import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import runtime_source
from runtime_test_fixture import REQUALIFIED_EVIDENCE_FIXTURE, recorded_runtime
import verify_s03_release_harness as gate
from verify_s03_followup import validate_release_pairs, verify as verify_followup


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    's03_release_cases', ROOT / 'tools/decision-coverage/s03_release_cases.py')
collector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collector)


class ReleaseHarnessSourceTests(unittest.TestCase):
    def test_locations_follow_source_lines_and_function_boundaries(self):
        source = ('fn other() {\n    if allowed {\n    }\n}\n\n'
                  'fn selected() {\n    if allowed {\n    }\n}\n')
        resolve = lambda text: collector.condition_location(text, 'selected', 'if allowed {', 'allowed')
        self.assertEqual(resolve(source), (7, 8))
        self.assertEqual(resolve('\n\n' + source), (9, 8))

    def test_missing_and_duplicate_source_conditions_fail(self):
        examples = (
            'fn other() {\n    if allowed {\n    }\n}\n',
            'fn selected() {\n    if changed {\n    }\n}\n',
            'fn selected() {\n    if allowed {\n    }\n    if allowed {\n    }\n}\n',
            'fn selected() {\n    if allowed {\n    }\n',
            'fn selected() {\n    if allowed {\n    }\n}\nfn selected() {\n}\n',
        )
        for source in examples:
            with self.subTest(source=source), self.assertRaises(ValueError):
                collector.condition_location(source, 'selected', 'if allowed {', 'allowed')

    def test_actual_selectors_resolve_each_expected_function(self):
        sites = collector.source_sites()
        self.assertEqual(len(sites), 4)
        self.assertEqual(len({site[0] for site in sites}), 4)
        for (_, path, line, column, marker, _), selector in zip(sites, collector.SELECTORS, strict=True):
            text = path.read_text().splitlines()[line - 1]
            self.assertTrue(text[column - 1:].startswith(selector[4]), marker)

    def test_only_one_executed_single_evaluation_mapping_is_eligible(self):
        function = dict(name='connect_before::one', count=1,
                        filenames=[str(collector.EGRESS)], branches=[[5, 8, 5, 30, 0, 1, 0, 0, 4]])
        report = dict(data=[dict(functions=[function])])
        self.assertEqual(collector.branch(report, collector.EGRESS, 5, 8, 'connect_before'),
                         dict(compiled_occurrence='connect_before::one', true_count=0, false_count=1))
        for change in ('another copy', 'merged', 'wrong source', 'wrong column', 'wrong function'):
            changed = copy.deepcopy(report)
            fn = changed['data'][0]['functions'][0]
            if change == 'another copy':
                changed['data'][0]['functions'].append(copy.deepcopy(fn))
            elif change == 'merged':
                fn['count'] = 2
                fn['branches'][0][4] = 1
            elif change == 'wrong source':
                fn['filenames'] = [str(collector.CRYPTO)]
            elif change == 'wrong column':
                fn['branches'][0][1] = 9
            else:
                fn['name'] = 'another_function'
            with self.subTest(change=change), self.assertRaises(ValueError):
                collector.branch(changed, collector.EGRESS, 5, 8, 'connect_before')


class ReleaseHarnessEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(recorded_runtime(REQUALIFIED_EVIDENCE_FIXTURE, 'verify_s03_release_harness'))
        cls.reports = [json.loads((gate.FOLDER / name).read_bytes()) for name in ('a.json', 'b.json')]

    def test_pinned_current_group_and_independent_repetition(self):
        self.assertEqual(gate.verify(), dict(candidate_pairs=4, repeated_executions=8, accepted_pairs=0,
                                            release_critical_denominator=None, release_coverage_percent=None))

    def test_mutations_reach_source_scope_and_observation_guards(self):
        changes = [
            (('schema',), 'technitiumdns-rs.s03-release-profile-pairs.v1', 'schema or scope'),
            (('review_status',), 'approved', 'schema or scope'),
            (('scope_limit',), 'daemon release coverage', 'schema or scope'),
            (('runtime_source', 'objects', 'crates'), '0' * 40, 'snapshot differs'),
            (('inputs', 'crates/tdns-transport/src/egress.rs'),
             'e5103d719f487f9b9ade581be43566caad914140c7c382936636444d78961639', 'recorded source differs'),
            (('source_sites', 0, 'line'), 302, 'source locations differ'),
            (('source_sites', 2, 'line'), 82, 'source locations differ'),
            (('build', 'profile'), 'debug', 'build identity differs'),
            (('observations', 0, 'application'), 'failed', 'application or artifact'),
            (('observations', 1, 'application_output'),
             'S03-EGRESS-DEADLINE-002 connected 127.0.0.1:54099', 'application outcome'),
            (('observations', 2, 'peer_observation'), None, 'stdout or peer outcome'),
            (('observations', 2, 'sites', 'S03-TLS-POLICY.provider.C1', 'true_count'), True,
             'isolated condition occurrence'),
            (('pairs', 0, 'compiled_occurrence'), 'wrong', 'candidate pairs'),
            (('controls_rejected',), gate.CONTROLS[:-1], 'rejection controls'),
        ]
        for path, value, reason in changes:
            report = copy.deepcopy(self.reports[0]); cell = report
            for key in path[:-1]:
                cell = cell[key]
            cell[path[-1]] = value
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, reason):
                gate.validate(report)

    def test_repetition_cannot_reuse_a_build_or_profile(self):
        with self.assertRaisesRegex(ValueError, 'reused build'):
            gate.validate_repetition([self.reports[0], self.reports[0]])
        changed = copy.deepcopy(self.reports)
        changed[1]['observations'][0]['profile_sha256'] = changed[0]['observations'][0]['profile_sha256']
        with self.assertRaisesRegex(ValueError, 'profile identity'):
            gate.validate_repetition(changed)

    def test_archive_mode_preserves_source_but_does_not_qualify_runtime_drift(self):
        actual = runtime_source.runtime_objects

        def altered(root, ref):
            result = actual(root, ref)
            return dict(result, crates='0' * 40) if ref == 'HEAD' else result

        with patch.object(runtime_source, 'runtime_objects', side_effect=altered):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current'):
                gate.validate(self.reports[0])
            self.assertEqual(gate.validate(self.reports[0], current=False), 4)
        for mode in (None, 0, 1, 'false'):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, 'mode must be boolean'):
                gate.validate(self.reports[0], current=mode)

    def test_historical_hash_stays_archived_and_strict_default_still_rejects_it(self):
        report = json.loads((ROOT / 'evidence/s03/release-profile-pairs-64944a7.json').read_bytes())
        with self.assertRaisesRegex(ValueError, 'release-profile input differs: crates/tdns-transport/src/egress.rs'):
            validate_release_pairs(ROOT, report, report['crate_tree'])
        validate_release_pairs(ROOT, report, report['crate_tree'], require_current=False)
        changed = copy.deepcopy(report)
        changed['inputs']['crates/tdns-transport/src/egress.rs'] = collector.sha(collector.EGRESS)
        with self.assertRaisesRegex(ValueError, 'release-profile input differs'):
            validate_release_pairs(ROOT, changed, changed['crate_tree'], require_current=False)

    def test_followup_cannot_archive_old_hash_without_current_qualification(self):
        with patch.object(gate, 'verify', side_effect=ValueError('current qualification missing')):
            with self.assertRaisesRegex(ValueError, 'current qualification missing'):
                verify_followup(gate.ROOT, refresh_release_harness=True)


if __name__ == '__main__':
    unittest.main()
