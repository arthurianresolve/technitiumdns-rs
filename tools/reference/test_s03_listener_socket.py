"""Rejection tests for S03-LISTENER-SOCKET-001."""

import copy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from runtime_test_fixture import S03_COHORT_FIXTURE, recorded_runtime
import runtime_source
import verify_s03_listener_socket as verifier


class ListenerSocketEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(recorded_runtime(
            S03_COHORT_FIXTURE, 's03_mapping_dispositions', 's03_listener_socket',
            'verify_s03_listener_socket'))
        cls.report = verifier.read_report(verifier.REPORT)

    def test_submitted_observations_and_controls(self):
        self.assertEqual(verifier.verify(), 4)
        self.assertEqual(verifier.controls(self.report), 26)

    def test_explicit_staged_report_uses_candidate_validation(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'listener-socket.json'
            path.write_text(json.dumps(self.report))
            self.assertEqual(verifier.verify(path), 4)

    def test_stale_runtime(self):
        objects = runtime_source.runtime_objects

        def changed_runtime(root, commit):
            actual = objects(root, commit)
            if commit == 'HEAD':
                actual['crates'] = '0'*40
            return actual

        with patch.object(runtime_source, 'runtime_objects', side_effect=changed_runtime):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current'):
                verifier.verify()

    def test_wire_identity_even_when_all_roles_and_repeats_agree(self):
        report = copy.deepcopy(self.report)
        for row in report['observations']:
            if row['case'] == 'port-any':
                row['application']['response_sha256'] = sha256(b'wrong response').hexdigest()
        with self.assertRaisesRegex(ValueError, 'packet identities'):
            verifier.validate(report)

    def test_question_suffix_compression_and_literal_owner(self):
        query = verifier.capture.wire.question(32101, 'policy.lab.example.com', 16)
        header = bytes.fromhex('7d65 8100 0001 0001 0000 0000')
        value = b'source=advanced-blocking-app; group=selected; domain=policy.lab.example.com'
        record = bytes.fromhex('0010 0001 0000001e') + bytes([0, len(value)+1, len(value)]) + value
        allowed = verifier.response_digests('port-any', query)
        for name in (query[12:-4], b'\xc0\x0c', b'\x06policy\xc0\x13'):
            self.assertIn(sha256(header + query[12:] + name + record).hexdigest(), allowed)
        self.assertNotIn(sha256(header + query[12:] + b'\xc0\x0d' + record).hexdigest(), allowed)

    def test_repeated_process_even_with_correct_binary(self):
        report = copy.deepcopy(self.report)
        rows = report['observations']
        rows[2]['process'] = rows[0]['process']
        with self.assertRaisesRegex(ValueError, 'identity reused'):
            verifier.validate(report)

    def test_logical_completion_is_never_an_observation(self):
        report = copy.deepcopy(self.report)
        row = next(r for r in report['observations'] if r['case'] == 'ipv6-ip')
        self.assertEqual(row['counts'][3], [0, 0])
        self.assertIs(report['pairs'][2]['fixed_inputs'][1][1], True)
        row['counts'][3] = [1, 0]
        with self.assertRaisesRegex(ValueError, 'primitive evaluations'):
            verifier.validate(report)

    def test_raw_export_must_isolate_one_invocation(self):
        name = self.report['compiled_occurrence']
        counts = self.report['observations'][0]['counts']
        function = dict(name=name, count=1, filenames=['/build/crates/tdns-policy/src/selector.rs'],
                        branches=[[*span, *pair, 0, 0, 4]
                                  for span, pair in zip(self.report['spans'], counts, strict=True)])

        def decode(*functions):
            return verifier.capture.function_counts(
                json.dumps(dict(data=[dict(functions=functions)])), name, self.report['spans'])

        self.assertEqual(decode(function), counts)
        with self.assertRaisesRegex(ValueError, 'attribution'):
            decode(function, function)
        for count in (0, 2, True):
            with self.assertRaisesRegex(ValueError, 'invocation'):
                decode(dict(function, count=count))
        function['branches'][0][0] += 1
        with self.assertRaisesRegex(ValueError, 'source condition'):
            decode(function)
