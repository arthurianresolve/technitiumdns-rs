"""Controls for the sequential plain-retry comparison and its cache observer."""

import copy
import json
import unittest

from runtime_test_fixture import CURRENT_S05_EVIDENCE_FIXTURE, recorded_runtime
from capture_plain_retry import query
from policy_report_wire import record_sections
from replay_native_timeout_fallback import fixture
import verify_plain_retry as checker
from verify_plain_retry import CURRENT_SUFFIX, FOLDER, validate_native, validate_original, verify


class PlainRetryEvidenceTests(unittest.TestCase):
    def test_paired_evidence(self):
        self.assertEqual(verify(require_current=False), 12)

    @recorded_runtime(CURRENT_S05_EVIDENCE_FIXTURE, 'verify_plain_retry', 'verify_s05_gap_evidence')
    def test_current_comparison(self):
        self.assertEqual(verify(checker.FOLDER), 12)
        with self.assertRaisesRegex(ValueError, 'mode must be boolean'):
            verify(require_current=1)

    @recorded_runtime(CURRENT_S05_EVIDENCE_FIXTURE, 'verify_plain_retry', 'verify_s05_gap_evidence')
    def test_current_binary_identity(self):
        stock = json.loads((FOLDER / f'stock{CURRENT_SUFFIX}.json').read_bytes())
        observer = json.loads((FOLDER / f'observer{CURRENT_SUFFIX}.json').read_bytes())
        stock['daemon_sha256'] = observer['daemon_sha256']
        with self.assertRaisesRegex(ValueError, 'stock/observer build differs'):
            validate_native(stock, 'stock')
        with self.assertRaises(ValueError):
            validate_native(json.loads((FOLDER / 'stock.json').read_bytes()), 'stock')

    def test_client_do_changes_only_opt_flags(self):
        spec, _ = fixture()
        plain, signed = (query(spec, 0, enabled) for enabled in (False, True))
        changed = bytearray(signed)
        changed[-4:-2] = b'\0\0'
        self.assertEqual(bytes(changed), plain)
        self.assertEqual(record_sections(plain)[2][0].ttl, 0)
        self.assertEqual(record_sections(signed)[2][0].ttl, 0x8000)

    def test_original_controls(self):
        baseline = json.loads((FOLDER / 'original.json').read_bytes())

        def invented_echo(record):
            record['results'][2]['replies'][0]['dnssec_ok'] = True

        def changed_warm_work(record):
            record['results'][2]['warm_peer_queries'] = 2

        def wrong_assembly(record):
            record['results'][0]['loaded_assemblies']['DnsServerCore'] = '0' * 64

        def missing_repeat(record):
            record['results'].pop()

        for mutate in (invented_echo, changed_warm_work, wrong_assembly, missing_repeat):
            with self.subTest(control=mutate.__name__):
                record = copy.deepcopy(baseline)
                mutate(record)
                with self.assertRaises(ValueError):
                    validate_original(record)

    def test_native_controls(self):
        baseline = json.loads((FOLDER / 'observer.json').read_bytes())

        def omitted_observations(record):
            record['results'][0]['snapshots'] = []

        def invented_proof_capability(record):
            record['results'][2]['snapshots'][0]['entries'][0]['signatures_requested'] = True

        def invented_warm_hit(record):
            record['results'][2]['rows'][1]['peer'] = []

        def wrong_selection(record):
            record['results'][0]['snapshots'][1]['entries'][0]['selected'] = False

        def removed_do(record):
            record['results'][2]['rows'][0]['client']['dnssec_ok'] = False

        def wrong_charge(record):
            record['results'][0]['snapshots'][0]['bytes'] += 1

        for mutate in (omitted_observations, invented_proof_capability, invented_warm_hit,
                       wrong_selection, removed_do, wrong_charge):
            with self.subTest(control=mutate.__name__):
                record = copy.deepcopy(baseline)
                mutate(record)
                with self.assertRaises(ValueError):
                    validate_native(record, 'observer', require_current=False)


if __name__ == '__main__':
    unittest.main()
