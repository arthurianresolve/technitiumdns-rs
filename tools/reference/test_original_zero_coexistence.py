"""Controls for the matching original lifecycle and its separate Rust differences."""

import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from runtime_test_fixture import verify_routes
from verify_original_zero_coexistence import (
    FOLDER, comparison, load_spec, validate, validate_trial, verify,
)
from zero_coexist_case import ROOT
from zero_coexist_original import RUNNER, materialize_runner


class OriginalZeroCoexistenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = json.loads((FOLDER / 'original.json').read_bytes())
        cls.stock = json.loads((FOLDER / 'stock.json').read_bytes())
        cls.spec = load_spec()

    def test_paired_original_lifecycle(self):
        self.assertEqual(verify(require_current=False), 64)
        self.assertEqual(verify_routes(verify), 64)

    def test_build_uses_committed_runner_files(self):
        scratch = ROOT / '.reference'
        scratch.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='original-source-control-', dir=scratch) as temporary:
            repository = Path(temporary) / 'repository'
            repository.mkdir()
            subprocess.run(['git', 'init', '-q'], cwd=repository, check=True, capture_output=True)
            runner = repository / RUNNER
            runner.mkdir(parents=True)
            (runner / 'Program.cs').write_text('// committed program\n')
            (runner / 'ResolverValidation.csproj').write_text('<Project />\n')
            subprocess.run(['git', 'add', '.'], cwd=repository, check=True, capture_output=True)
            subprocess.run(['git', '-c', 'user.name=Reference fixture', '-c', 'user.email=reference@example.invalid',
                            '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'fixture'],
                           cwd=repository, check=True, capture_output=True)
            commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repository, text=True).strip()
            (runner / 'Program.cs').write_text('// changed working copy\n')
            (runner / 'Untracked.cs').write_text('// uncommitted source\n')
            destination = Path(temporary) / 'source'
            materialize_runner(commit, destination, repository)
            self.assertEqual({p.name for p in destination.iterdir()}, {'Program.cs', 'ResolverValidation.csproj'})
            self.assertEqual((destination / 'Program.cs').read_text(), '// committed program\n')

    def test_capture_identity_controls(self):
        def missing_repeat(record):
            record['results'].pop()

        def duplicate_process(record):
            record['results'][1]['process'] = record['results'][0]['process']

        def wrong_assembly(record):
            record['results'][0]['loaded_assemblies']['DnsServerCore'] = '0' * 64

        def wrong_overlay(record):
            record['runner_overlay_sha256'] = '0' * 64

        for mutate in (missing_repeat, duplicate_process, wrong_assembly, wrong_overlay):
            with self.subTest(control=mutate.__name__):
                record = copy.deepcopy(self.original)
                mutate(record)
                with self.assertRaises(ValueError):
                    validate(record)

    def test_original_outcome_controls(self):
        baseline = next(row for row in self.original['results'] if not row['validating'])

        def substituted_rust_answer(row):
            row['replies'][5]['address'] = self.spec['answers']['covering']

        def invented_zero_echo(row):
            row['replies'][5]['ecs'] = dict(address='0.0.0.0', source=0, scope=0)

        def invented_nonvalidating_do(row):
            row['replies'][3]['do'] = True

        def invented_signature(row):
            row['replies'][3]['signatures'] = [15]

        def wrong_loopback_source(row):
            row['queries'][0]['source'] = '2001:db8::22'

        def missing_coexistence(row):
            row['replies'][2]['retained'].pop()

        def expired_record_marked_fresh(row):
            expired = next(entry for entry in row['replies'][6]['retained'] if entry['expired'])
            expired['expired'] = False

        def missing_authority(row):
            row['authority']['peer_queries'] = 1

        for mutate in (substituted_rust_answer, invented_zero_echo, invented_nonvalidating_do,
                       invented_signature, wrong_loopback_source, missing_coexistence,
                       expired_record_marked_fresh, missing_authority):
            with self.subTest(control=mutate.__name__):
                row = copy.deepcopy(baseline)
                mutate(row)
                with self.assertRaises(ValueError):
                    validate_trial(row, self.spec)

    def test_comparison_controls(self):
        def missing_expected_difference(record):
            record['results'][0]['replies'][5]['address'] = self.stock['results'][0]['replies'][5]['address']

        def unexpected_answer_difference(record):
            record['results'][0]['replies'][3]['address'] = self.spec['answers']['covering']

        def wrong_ad(record):
            record['results'][0]['replies'][3]['ad'] = True

        def excessive_matching_answer_age(record):
            record['results'][0]['replies'][3]['ttl'] += 2

        for mutate in (missing_expected_difference, unexpected_answer_difference, wrong_ad,
                       excessive_matching_answer_age):
            with self.subTest(control=mutate.__name__):
                record = copy.deepcopy(self.original)
                mutate(record)
                with self.assertRaises(ValueError):
                    comparison(record, self.stock)


if __name__ == '__main__':
    unittest.main()
