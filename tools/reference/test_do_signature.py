"""Reject missing observations and altered compatibility fields in the fresh captures."""

import copy
import json
import unittest

import verify_do_signature as checker
from runtime_test_fixture import SIGNED_EVIDENCE_FIXTURE, recorded_runtime
from verify_do_signature import FOLDER, validate_native, validate_negative, validate_original, verify


class DoSignatureEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = json.loads((FOLDER / 'original.json').read_bytes())
        cls.native = json.loads((FOLDER / 'native-a.json').read_bytes())
        cls.negative = json.loads((FOLDER / 'negative-a.json').read_bytes())

    def test_paired_evidence(self):
        self.assertEqual(verify(require_current=False), 84)

    def test_current_evidence(self):
        with recorded_runtime(SIGNED_EVIDENCE_FIXTURE, 'verify_do_signature'):
            self.assertEqual(verify(checker.FOLDER), 84)
        with self.assertRaises(ValueError):
            validate_native(self.native)
        with self.assertRaisesRegex(ValueError, 'mode must be boolean'):
            verify(require_current=0)

    def test_original_controls(self):
        def missing_do(record):
            record['results'][1]['replies'][0].pop('dnssec_ok')

        def invented_echo(record):
            record['results'][1]['replies'][0]['dnssec_ok'] = True

        def wrong_assembly(record):
            record['results'][0]['loaded_assemblies']['DnsServerCore'] = '0' * 64

        def missing_repeat(record):
            record['results'].pop()

        def altered_connections(record):
            record['results'][16]['encrypted_connections'] = 2

        def reused_server(record):
            record['results'][1]['process'] = record['results'][0]['process']

        for mutate in (missing_do, invented_echo, wrong_assembly, missing_repeat,
                       altered_connections, reused_server):
            with self.subTest(control=mutate.__name__):
                record = copy.deepcopy(self.original)
                mutate(record)
                with self.assertRaises(ValueError):
                    validate_original(record)

    def test_native_controls(self):
        def changed_do(record):
            record['results'][1]['replies'][0]['dnssec_ok'] = False

        def missing_signature(record):
            record['results'][1]['replies'][0]['answers'] = [1]

        def changed_warm_work(record):
            record['results'][1]['replies'][1]['peer_queries'] += 1

        def changed_peer_do(record):
            record['results'][8]['peer'][0]['do'] = False

        def unauthenticated_signature_marked_secure(record):
            trial = next(row for row in record['results'] if row['mode'] == 'https'
                         and not row['validating'] and row['scenario'] == 'altered_signature')
            trial['replies'][1]['ad'] = True

        def missing_authority(record):
            record['local_authority_controls'] -= 1

        def missing_plain_control(record):
            record['plain_client_controls'] -= 1

        for mutate in (changed_do, missing_signature, changed_warm_work, changed_peer_do,
                       unauthenticated_signature_marked_secure,
                       missing_authority, missing_plain_control):
            with self.subTest(control=mutate.__name__):
                record = copy.deepcopy(self.native)
                mutate(record)
                with self.assertRaises(ValueError):
                    validate_native(record, require_current=False)

    def test_negative_controls(self):
        def omitted_ad(record):
            record['trials']['ordinary'][0]['replies'][0].pop('ad')

        def accepted_invalid_denial(record):
            record['trials']['semantic'][0]['replies'][0].update(rcode=0, ad=True)

        def lost_cd_proof(record):
            record['trials']['semantic'][0]['replies'][2]['authority'] = []

        def wrong_ede(record):
            record['trials']['semantic'][0]['replies'][2]['ede'][0]['code'] = 12

        def missing_authority(record):
            record['local_authority_controls'] -= 1

        for mutate in (omitted_ad, accepted_invalid_denial, lost_cd_proof, wrong_ede, missing_authority):
            with self.subTest(control=mutate.__name__):
                record = copy.deepcopy(self.negative)
                mutate(record)
                with self.assertRaises(ValueError):
                    validate_negative(record, require_current=False)


if __name__ == '__main__':
    unittest.main()
