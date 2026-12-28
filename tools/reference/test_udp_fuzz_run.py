"""Independent rejection controls for the source-bound MI-006 fuzz record."""

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from verify_udp_fuzz_run import (
    DEFAULT_REPORT,
    INPUTS,
    REGRESSION_INPUT,
    ROOT,
    corpus_summary,
    git_blob,
    regression_corpus_summary,
    sha,
    verify,
)


class UdpFuzzRunTests(unittest.TestCase):
    def setUp(self):
        self.report = json.loads(DEFAULT_REPORT.read_text())

    def test_source_corpus_and_two_run_record(self):
        result = verify(self.report)
        self.assertEqual(result['case'], 'S03-UDP-002')
        self.assertEqual(result['seed_cases'], 109)
        self.assertEqual(result['regression_seed_cases'], 3)
        self.assertEqual(result['executions'], 110000)
        self.assertEqual(result['qualification_credit'], 0)

    def test_paired_socket_report_uses_the_same_candidate_commit(self):
        comparison = json.loads(DEFAULT_REPORT.with_name('comparison.json').read_text())
        # This is an identity regression, not the current-source evidence gate.
        # The standalone comparator rejects the archived report after its
        # source commit is superseded.
        self.assertEqual(comparison['source_commit'], self.report['source_commit'])
        self.assertEqual(comparison['results']['udp_counts'],
                         {'identical': 80, 'S03-UDP-EDE': 27,
                          'S03-UDP-GLUE-NO-OPT': 2})

    def test_fuzz_lockfile_mutation_is_rejected(self):
        changed = copy.deepcopy(self.report)
        changed['inputs_sha256']['fuzz/Cargo.lock'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'lockfiles differs'):
            verify(changed)

    def test_missing_boundary_seed_is_rejected(self):
        changed = copy.deepcopy(self.report)
        changed['seed_corpus']['cases'] -= 1
        with self.assertRaisesRegex(ValueError, 'seed corpus identity'):
            verify(changed)

    def test_missing_retained_fuzzer_regression_is_rejected(self):
        changed = copy.deepcopy(self.report)
        commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        changed['source_commit'] = commit
        changed['inputs_sha256'] = {
            path: sha(git_blob(ROOT, commit, path)) for path in (*INPUTS, REGRESSION_INPUT)
        }
        changed['runtime_source'] = {
            name: subprocess.check_output(['git', 'rev-parse', f'{commit}:{name}'], cwd=ROOT,
                                          text=True).strip()
            for name in ('crates', 'vendor')
        }
        changed['seed_corpus'] = corpus_summary(git_blob(ROOT, commit, 'fuzz/udp-budget.tsv'))
        changed['regression_corpus'] = regression_corpus_summary(
            git_blob(ROOT, commit, REGRESSION_INPUT)
        )
        self.assertEqual(verify(changed)['regression_seed_cases'], 3)
        changed['regression_corpus']['cases'] -= 1
        with self.assertRaisesRegex(ValueError, 'regression seed corpus identity'):
            verify(changed)

    def test_nonzero_native_exit_is_rejected(self):
        changed = copy.deepcopy(self.report)
        changed['runs'][1]['native_exit'] = 1
        with self.assertRaisesRegex(ValueError, 'run contract'):
            verify(changed)

    def test_recorded_build_environment_is_checked(self):
        changed = copy.deepcopy(self.report)
        changed['execution_environment']['asan_build_target'] = 'unrecorded path'
        with self.assertRaisesRegex(ValueError, 'build environment differs'):
            verify(changed)

    def test_fuzzer_artifact_digest_is_checked_when_artifacts_are_available(self):
        changed = copy.deepcopy(self.report)
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            contents = {
                'msrv-binary': b'msrv binary',
                'msrv-log': b'#10000 DONE\nDone 10000 runs in 0 second(s)\n',
                'asan-binary': b'asan binary',
                'asan-log': b'#100000 DONE\nDone 100000 runs in 4 second(s)\n',
            }
            paths = {}
            for name, data in contents.items():
                path = folder / name
                path.write_bytes(data)
                paths[name] = path
            changed['runs'][0]['fuzzer_binary_sha256'] = hashlib.sha256(b'msrv binary').hexdigest()
            changed['runs'][0]['captured_log_sha256'] = hashlib.sha256(contents['msrv-log']).hexdigest()
            changed['runs'][1]['fuzzer_binary_sha256'] = hashlib.sha256(b'asan binary').hexdigest()
            changed['runs'][1]['captured_log_sha256'] = hashlib.sha256(contents['asan-log']).hexdigest()
            changed['runs'][0]['fuzzer_binary_sha256'] = '0' * 64
            with self.assertRaisesRegex(ValueError, 'msrv-binary digest differs'):
                verify(changed, artifacts=paths)


if __name__ == '__main__':
    unittest.main()
