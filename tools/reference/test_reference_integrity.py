"""Source and archive checks must also hold under python -O."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from compare import ROOT
from compare_forwarded_validation import compare as compare_forwarded_validation
import s00
from reviewed_evidence import (
    check_encrypted, check_encrypted_cancel, check_encrypted_reuse, check_resolver_egress,
    check_forwarded_validation, check_iterative_validation, check_transport,
    check_s03_destination_edge, check_s03_destination_refresh, check_validation, check_worker_trials,
    S03_SUPPLEMENTS, check_s03_destination_replay, read_s03_supplement,
    verify_s00, verify_s03, verify_s03_supplements, verify_s04_decisions,
)


class ReferenceIntegrityTests(unittest.TestCase):
    def test_bad_first_blob(self):
        calls = []

        def fake_git(command, cwd=None):
            calls.append(command[1])
            if command[1:] == ['rev-parse', 'HEAD']:
                value = s00.PINS[cwd.name]
            elif command[1] == 'hash-object':
                value = 'wrong'
            else:
                value = ''
            return subprocess.CompletedProcess(command, 0, stdout=value.encode())

        with patch.object(s00, 'run', fake_git):
            with self.assertRaisesRegex(ValueError, 'source blob mismatch'):
                s00.verify_sources()
        self.assertEqual(calls.count('hash-object'), 1)

    def test_optimized_python(self):
        result = subprocess.run([sys.executable, '-B', '-O', '-m', 'unittest',
                                 'test_reference_integrity.ReferenceIntegrityTests.test_bad_first_blob'],
                                cwd=Path(__file__).parent, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_corrupted_frozen_result(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory) / 's00'
            shutil.copytree(ROOT / 'evidence/s00', folder)
            verify_s00(folder)
            (folder / 'review-2026-12-15/ttl-expected.jsonl').write_bytes(b'')
            with self.assertRaisesRegex(ValueError, 'S00 evidence digest mismatch: .*ttl-expected'):
                verify_s00(folder)

    def test_incomplete_or_expanded_index(self):
        index = json.loads((ROOT / 'evidence/s00/sha256.json').read_text())
        short = index.copy()
        del short['rebuild.json']
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            for changed in ({}, short, {**index, 'unexpected.json': '0' * 64}):
                (folder / 'sha256.json').write_text(json.dumps(changed))
                with self.assertRaisesRegex(ValueError, 'S00 digest index'):
                    verify_s00(folder)


class SupplementalEvidenceTests(unittest.TestCase):
    def test_current_destination_edge_pairs_are_bound_and_zero_credit(self):
        edge = json.loads((ROOT / 'evidence/s03/udp-destination-edge-current.json').read_bytes())
        base_path = ROOT / 'evidence/s03/udp-destination-daemon-current.json'
        base = json.loads(base_path.read_bytes())
        digest = hashlib.sha256(base_path.read_bytes()).hexdigest()
        check_s03_destination_edge(edge, base, digest)

        damaged = json.loads(json.dumps(edge))
        damaged['pairs'][0]['branch_counts'][1] = [0, 1]
        with self.assertRaisesRegex(ValueError, 'candidate pair or zero-credit verdict'):
            check_s03_destination_edge(damaged, base, digest)

        damaged = json.loads(json.dumps(edge))
        damaged['review_status'] = 'accepted'
        with self.assertRaisesRegex(ValueError, 'grants or changes review credit'):
            check_s03_destination_edge(damaged, base, digest)

    def test_current_destination_refresh_is_bound_and_zero_credit(self):
        record = json.loads((ROOT / 'evidence/s03/udp-destination-daemon-current-4689c2e4.json').read_bytes())
        check_s03_destination_refresh(ROOT, record)

        damaged = json.loads(json.dumps(record))
        damaged['coverage_credit']['independently_accepted_pairs'] = 1
        with self.assertRaisesRegex(ValueError, 'grants coverage credit'):
            check_s03_destination_refresh(ROOT, damaged)

        damaged = json.loads(json.dumps(record))
        damaged['inventory']['path'] = 'evidence/s03/current-refresh-16fe690b/inventory.json.gz'
        with self.assertRaisesRegex(ValueError, 'inventory pin differs'):
            check_s03_destination_refresh(ROOT, damaged)

        damaged = json.loads(json.dumps(record))
        damaged['pairs'].pop()
        with self.assertRaisesRegex(ValueError, 'candidate pair count differs'):
            check_s03_destination_refresh(ROOT, damaged)

    def test_every_destination_release_record_keeps_its_own_supplement_pin(self):
        submitted = {path.name for path in (ROOT / 'evidence/s03').glob('udp-destination-daemon-current*.json')}
        registered = {name for name in S03_SUPPLEMENTS if name.startswith('udp-destination-daemon-current')}
        self.assertEqual(submitted, registered)
        self.assertNotEqual(S03_SUPPLEMENTS['udp-destination-daemon-current.json'],
                            S03_SUPPLEMENTS['udp-destination-daemon-current-a821a036.json'])

    def test_destination_replay_records_preserve_historical_freshness(self):
        for name, inputs, changed in (
            ('replay-udp-destination-current-15a12ee8.json', 'unchanged_inputs', []),
            ('replay-udp-destination-current-d205ab35.json', 'requalification_required', [
                'crates/tdns-resolver/src/pool.rs',
                'crates/tdns-resolver/src/pool/tests.rs',
                'crates/tdnsd/src/dns.rs',
                'crates/tdnsd/src/main.rs',
                'evidence/s03/udp-destination-daemon-current.json',
                'qualification/s03_udp_destination_current_release.py',
            ]),
        ):
            with self.subTest(name=name):
                record = json.loads((ROOT / 'evidence/s03' / name).read_bytes())
                self.assertEqual(record['campaigns'][0]['inputs'], inputs)
                self.assertEqual(record['freshness']['changed'], changed)
                check_s03_destination_replay(name, record)
                record['campaigns'][0]['result'] = 'failed'
                with self.assertRaisesRegex(
                        ValueError, 'S03 UDP destination replay scope or freshness classification changed'):
                    check_s03_destination_replay(name, record)

    def test_s03_supplements_are_required_and_pinned(self):
        from s03_cohort import CURRENT, SELECTOR

        releases = {path.name for path in (ROOT / 'evidence/s03').glob('udp-destination-daemon-current*.json')}
        releases.add('udp-destination-edge-current.json')
        registered = {
            name for name in S03_SUPPLEMENTS
            if name.startswith('udp-destination-daemon-current') or name == 'udp-destination-edge-current.json'
        }
        self.assertEqual(releases, registered)
        verify_s03_supplements(ROOT)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            folder = root / 'evidence/s03'
            folder.mkdir(parents=True)
            for path in (ROOT / 'evidence/s03').glob('*.json'):
                shutil.copyfile(path, folder / path.name)
            parent = folder / 'current-refresh-0af69deb' / 'udp-destination.json'
            parent.parent.mkdir(parents=True)
            shutil.copyfile(ROOT / 'evidence/s03/current-refresh-0af69deb/udp-destination.json', parent)
            shutil.copyfile(ROOT / 'evidence/s03/current-refresh-0af69deb/inventory.json.gz',
                            parent.parent / 'inventory.json.gz')
            shutil.copytree(CURRENT, folder / CURRENT.name)
            selector = root / SELECTOR
            selector.unlink()
            with self.assertRaisesRegex(ValueError, 'evidence set is incomplete'):
                verify_s03(root)
            selector.write_text('{}')
            with self.assertRaisesRegex(ValueError, 'invalid S03 cohort selector'):
                verify_s03(root)
            shutil.copyfile(ROOT / SELECTOR, selector)
            extra = folder / 'unexpected.json'
            extra.write_text('{}')
            with self.assertRaisesRegex(ValueError, 'unreviewed S03 report: unexpected'):
                verify_s03(root)
            extra.unlink()
            for name in S03_SUPPLEMENTS:
                path = folder / name
                original = path.read_bytes()
                path.unlink()
                with self.assertRaises(FileNotFoundError):
                    read_s03_supplement(root, name, S03_SUPPLEMENTS[name])
                path.write_bytes(original + b' ')
                with self.assertRaisesRegex(ValueError, 'S03 supplement changed'):
                    read_s03_supplement(root, name, S03_SUPPLEMENTS[name])
                path.write_bytes(original)

    def test_transport_counts_and_coverage_pairs_are_required(self):
        for name, patch_fields in (
            ('egress-comparison', dict(observed_queries=0)),
            ('transport-interop-replay', dict(exchanges=[])),
            ('udp-budget-comparison', dict(exact_udp_responses=0)),
            ('recursion-pairs', dict(pairs=[])),
        ):
            with self.subTest(name=name):
                report = json.loads((ROOT / f'evidence/s03/{name}.json').read_text())
                report.update(patch_fields)
                with self.assertRaises(ValueError):
                    check_transport(name, report)
        paired = json.loads((ROOT / 'evidence/s03/egress-paired.json').read_text())
        paired['runs'][1]['matching_queries'] = 0
        with self.assertRaisesRegex(ValueError, 'paired egress counts'):
            check_transport('egress-paired', paired)

    def test_missing_adapter_results(self):
        for group, check, changes in (
            ('encrypted', check_encrypted, {'udp_observer_control': False}),
            ('validation', check_validation, {'trials': []}),
            ('observations', check_worker_trials, {'cache_first': []}),
        ):
            with self.subTest(group=group):
                report = json.loads((ROOT / f'evidence/s05/resolver-spike-{group}.json').read_text())
                report.update(changes)
                with self.assertRaises(ValueError):
                    check(report)

    def test_encrypted_cancellation_and_fresh_recovery(self):
        path = ROOT / 'evidence/s05/resolver-spike-encrypted-cancel.json'
        check_encrypted_cancel(json.loads(path.read_bytes()))
        for i, (field, wrong) in enumerate((
            ('cancelled_replies', 0), ('requests_after_expiry', 1), ('fresh_requests', 0), ('fresh_answer', '192.0.2.1'),
        )):
            with self.subTest(field=field):
                report = json.loads(path.read_bytes())
                report['trials'][i][field] = wrong
                with self.assertRaisesRegex(ValueError, 'cancellation or recovery'):
                    check_encrypted_cancel(report)

    def test_same_client_encrypted_recovery_and_failed_observation(self):
        for corrected, suffix in ((False, '-before'), (True, '')):
            path = ROOT / f'evidence/s05/resolver-spike-encrypted-reuse{suffix}.json'
            report = json.loads(path.read_bytes())
            check_encrypted_reuse(report, corrected)
            for field, wrong in (
                ('followup_answer', '192.0.2.1'),
                ('followup_peer_requests', 0),
                ('same_observed_connection', not report['trials'][2]['same_observed_connection']),
            ):
                with self.subTest(corrected=corrected, field=field):
                    mutated = json.loads(path.read_bytes())
                    mutated['trials'][2][field] = wrong
                    with self.assertRaisesRegex(ValueError, 'same-client encrypted recovery'):
                        check_encrypted_reuse(mutated, corrected)

    def test_resolver_egress_requires_source_and_fresh_bind_failure(self):
        path = ROOT / 'evidence/s05/resolver-spike-egress.json'
        check_resolver_egress(json.loads(path.read_bytes()))
        for field, index, value in (
            ('peer_events', 1, '192.0.2.10'),
            ('trials', 6, None),
        ):
            with self.subTest(field=field):
                report = json.loads(path.read_bytes())
                if field == 'peer_events':
                    report[field][index]['source'] = value
                else:
                    report[field][index]['error'] = value
                with self.assertRaisesRegex(ValueError, 'resolver egress outcomes or peer attribution'):
                    check_resolver_egress(report)
        report = json.loads(path.read_bytes())
        report['peer_events'].pop()
        with self.assertRaisesRegex(ValueError, 'resolver egress outcomes or peer attribution'):
            check_resolver_egress(report)

    def test_iterative_validation_rejects_missing_or_unsafe_outcomes(self):
        path = ROOT / 'evidence/s05/resolver-spike-iterative-validation.json'
        check_iterative_validation(json.loads(path.read_bytes()))
        for index, field, wrong in (
            (2, 'adapter_answer', 'plain_address'),
            (5, 'wrong_do_control_rejected', False),
            (8, 'warm_queries', [{'name': 'lab.example.com.', 'type': 1}]),
        ):
            with self.subTest(field=field):
                report = json.loads(path.read_bytes())
                report['trials'][index][field] = wrong
                with self.assertRaisesRegex(ValueError, 'iterative validation, peer activity'):
                    check_iterative_validation(report)
        report = json.loads(path.read_bytes())
        report['trials'][0]['cold_queries'][0]['source'] = '127.0.0.21'
        with self.assertRaisesRegex(ValueError, 'iterative validation, peer activity'):
            check_iterative_validation(report)
        report = json.loads(path.read_bytes())
        del report['trials'][0]['cold_queries'][0]['ecs']
        with self.assertRaisesRegex(ValueError, 'iterative validation, peer activity'):
            check_iterative_validation(report)

    def test_forwarded_validation_preserves_bogus_and_peer_differences(self):
        path = ROOT / 'evidence/s05/resolver-spike-forwarded-validation.json'
        check_forwarded_validation(json.loads(path.read_bytes()))
        for trial, phase, field, wrong in (
            (1, 'warm_queries', None, []),
            (2, 'cold', 'validation_error', None),
            (3, 'cold_queries', 8, None),
            (4, 'checking_disabled', 'ede', 0),
        ):
            with self.subTest(trial=trial, phase=phase, field=field):
                report = json.loads(path.read_bytes())
                if phase == 'cold_queries':
                    report['trials'][trial][phase].pop(field)
                elif phase == 'warm_queries':
                    report['trials'][trial][phase] = wrong
                else:
                    report['trials'][trial][phase][field] = wrong
                with self.assertRaisesRegex(ValueError, 'forwarded validation outcome or peer trace'):
                    check_forwarded_validation(report)

    def test_forwarded_validation_comparison_keeps_reference_independent(self):
        root = ROOT / 'evidence/s05'
        inputs = json.loads((root / 'resolver-validation-inputs.json').read_bytes())
        original = json.loads((root / 'resolver-validation-reference.json').read_bytes())
        candidate = json.loads((root / 'resolver-spike-forwarded-validation.json').read_bytes())
        comparison = compare_forwarded_validation(original, candidate, inputs, 'original', 'candidate')
        self.assertEqual(len(comparison['trials']), 5)
        original['trials'][1]['replies'][0]['ede'][-1]['code'] = 9
        with self.assertRaisesRegex(ValueError, 'validation verdict differs'):
            compare_forwarded_validation(original, candidate, inputs, 'original', 'candidate')
        original = json.loads((root / 'resolver-validation-reference.json').read_bytes())
        candidate['trials'][1]['cold_queries'][0]['cd'] = True
        with self.assertRaisesRegex(ValueError, 'forwarded validation outcome or peer trace'):
            compare_forwarded_validation(original, candidate, inputs, 'original', 'candidate')

    def test_iterative_chain_requires_each_delegation_in_order(self):
        path = ROOT / 'evidence/s05/resolver-spike-iterative-validation.json'
        for index, position, change in (
            (2, -1, dict(name='lab.example.com.', type=1)),
            (5, 5, dict(type=48)),
            (8, 1, dict(name='com.')),
            (11, 4, dict(type=48)),
        ):
            with self.subTest(trial=index, query=position):
                report = json.loads(path.read_bytes())
                report['trials'][index]['cold_queries'][position].update(change)
                with self.assertRaisesRegex(ValueError, 'iterative validation, peer activity'):
                    check_iterative_validation(report)
        report = json.loads(path.read_bytes())
        queries = report['trials'][2]['cold_queries']
        queries[4], queries[5] = queries[5], queries[4]
        with self.assertRaisesRegex(ValueError, 'iterative validation, peer activity'):
            check_iterative_validation(report)

    def test_iterative_outcomes_require_typed_fields(self):
        path = ROOT / 'evidence/s05/resolver-spike-iterative-validation.json'
        for index, phase, field, value in (
            (2, 'warm', 'signatures', 0),
            (2, 'cold', 'signatures', True),
            (11, 'cold', 'ad', True),
            (8, 'warm', 'ede', 9),
            (1, 'cold', 'ede', None),
            (2, 'cold', 'rcode', 2),
        ):
            with self.subTest(trial=index, phase=phase, field=field):
                report = json.loads(path.read_bytes())
                outcome = report['trials'][index][phase]
                del outcome[field]
                with self.assertRaisesRegex(ValueError, 'iterative validation, peer activity'):
                    check_iterative_validation(report)
                outcome[field] = value
                with self.assertRaisesRegex(ValueError, 'iterative validation, peer activity'):
                    check_iterative_validation(report)

    def test_missing_or_changed_decision_records(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            folder = root / 'evidence/s04'
            folder.mkdir(parents=True)
            for path in (ROOT / 'evidence/s04').glob('*-decisions.json'):
                (folder / path.name).write_bytes(path.read_bytes())
            verify_s04_decisions(root)
            path = folder / 'report-mode-decisions.json'
            original = json.loads(path.read_bytes())
            path.write_text(json.dumps({**original, 'pairs': [], 'observations': []}))
            with self.assertRaisesRegex(ValueError, 'cases or pairs'):
                verify_s04_decisions(root)
            path.write_text(json.dumps({**original, 'binary_sha256': '0' * 64}))
            with self.assertRaisesRegex(ValueError, 'summaries changed'):
                verify_s04_decisions(root)
            path.unlink()
            with self.assertRaisesRegex(ValueError, 'summary set'):
                verify_s04_decisions(root)
