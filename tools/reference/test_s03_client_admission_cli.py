"""Keep source-matched CLI observations separate from accepted pair credit."""
import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from runtime_test_fixture import PERSISTENCE_FIXTURE, recorded_runtime
import runtime_source
import verify_s03_client_admission_cli as verifier


class AdmissionConditionSites(unittest.TestCase):
    def test_require_exactly_one_site_per_condition_in_source_order(self):
        capture = verifier.capture
        sites = [dict(path=capture.SOURCE, span=list(span)) for span in capture.SPANS]
        other = dict(sites[0], path='another.rs')
        self.assertEqual(capture.condition_sites(dict(sites=[other, *reversed(sites)])), sites)
        with self.assertRaisesRegex(ValueError, 'missing admission condition'):
            capture.condition_sites(dict(sites=[other, *sites[1:]]))
        with self.assertRaisesRegex(ValueError, 'duplicate admission condition'):
            capture.condition_sites(dict(sites=[*sites, sites[0]]))


class AdmissionOptionEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(recorded_runtime(PERSISTENCE_FIXTURE, 'verify_s03_client_admission_cli'))
        cls.report = json.loads(verifier.REPORT.read_bytes())

    def test_submitted_record_and_rejection_controls(self):
        self.assertEqual(verifier.validate(self.report), 4)
        self.assertEqual(verifier.controls(self.report), 26)

    def test_current_runtime_guard_is_required(self):
        objects = runtime_source.runtime_objects

        def changed_runtime(root, commit):
            actual = objects(root, commit)
            if commit == 'HEAD':
                actual['crates'] = '0'*40
            return actual

        with patch.object(runtime_source, 'runtime_objects', side_effect=changed_runtime):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
                verifier.validate(self.report)

    def raw_fixture(self):
        report = self.report
        row = report['observations'][0]
        branches = [[0]*9 for _ in range(max(report['indices'])+1)]
        for index, span, counts in zip(report['indices'], report['spans'], row['counts'], strict=True):
            branches[index] = [*span, *counts, 0, 0, 4]
        function = dict(name=report['compiled_occurrence'], count=1, branches=branches,
                        filenames=['/recorded-build/'+verifier.capture.SOURCE])
        return row, dict(data=[dict(functions=[function])])

    def test_raw_mapping_can_be_audited_from_another_worktree(self):
        row, raw = self.raw_fixture()
        self.assertEqual(verifier.compiled_function(self.report, json.dumps(raw), row),
                         Path('/recorded-build/'+verifier.capture.SOURCE))

    def test_raw_function_must_have_one_unambiguous_invocation(self):
        row, raw = self.raw_fixture()
        function = raw['data'][0]['functions'][0]
        for count in (0, 2, True):
            altered = copy.deepcopy(raw)
            altered['data'][0]['functions'][0]['count'] = count
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, 'raw invocation count'):
                verifier.compiled_function(self.report, json.dumps(altered), row)
        raw['data'][0]['functions'].append(copy.deepcopy(function))
        with self.assertRaisesRegex(ValueError, 'attribution is ambiguous'):
            verifier.compiled_function(self.report, json.dumps(raw), row)

    def test_raw_condition_span_kind_counts_and_file_are_required(self):
        row, raw = self.raw_fixture()
        index = self.report['indices'][0]
        changes = [lambda f: f['branches'][index].__setitem__(0, 1),
                   lambda f: f['branches'][index].__setitem__(4, True),
                   lambda f: f['branches'][index].__setitem__(4, 1),
                   lambda f: f['branches'][index].__setitem__(8, 0),
                   lambda f: f.update(filenames=['/recorded-build/vendor/another.rs']),
                   lambda f: f.update(name='another compiled copy')]
        for change in changes:
            altered = copy.deepcopy(raw)
            change(altered['data'][0]['functions'][0])
            with self.subTest(change=change), self.assertRaises(ValueError):
                verifier.compiled_function(self.report, json.dumps(altered), row)

    def test_pair_source_proposal_cannot_replace_observed_evaluations(self):
        altered = copy.deepcopy(self.report)
        altered['observations'][0]['counts'][3] = [0, 1]
        with self.assertRaisesRegex(ValueError, 'actual invocation/evaluation counts differ'):
            verifier.validate(altered)


if __name__ == '__main__':
    unittest.main()
