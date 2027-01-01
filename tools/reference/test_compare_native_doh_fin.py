"""Keep incomplete HTTP data, frozen references and upstream differences visible."""

import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from compare_native_doh_fin import MODES, compare, validate_run
import runtime_source
import verify_native_doh_fin as publication


class NativeFinTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = {p: {m: [] for m in MODES} for p in ('TLSv1_2', 'TLSv1_3')}
        for protocol, tag in [('TLSv1_2', 'tls12'), ('TLSv1_3', 'tls13')]:
            for mode in MODES:
                for repeat in (1, 2):
                    path = publication.COHORT / f'{mode}-{tag}-{repeat}.json'
                    cls.runs[protocol][mode].append(json.loads(path.read_bytes()))

    def reject(self, mutate, message):
        run = copy.deepcopy(self.runs['TLSv1_3']['rust-managed'][0])
        mutate(run)
        with self.assertRaisesRegex(ValueError, message):
            validate_run(run, 'rust-managed', 'TLSv1_3')

    def test_offline_checker_imports_without_the_live_http2_peer(self):
        subprocess.run(
            [sys.executable, '-B', '-c', "import sys; sys.modules['h2'] = None; import verify_native_doh_fin"],
            cwd=Path(__file__).parent, check=True,
        )

    def test_pinned_archive_matches_replies_without_hiding_upstream_differences(self):
        result = publication.verify(current=False)
        self.assertEqual(result['client_replies'], 84)
        self.assertEqual(result['reply_differences'], [])
        for row in result['upstream_comparisons']:
            self.assertEqual(row['original_posts'], 4)
            self.assertEqual(row['rust_posts'], 5 if row['mode'] == 'rust-hickory' else 4)
            self.assertEqual(set(row['original_dnssec_ok']), {False})
            self.assertEqual(set(row['rust_dnssec_ok']), {True})
            self.assertEqual(set(row['rust_authorities']), {
                'peer.lab.example.com' if row['mode'] == 'rust-hickory' else 'peer.lab.example.com:8854'})
        self.assertEqual(result['independent_review'], 'pending')

    def test_current_replay_rejects_runtime_changes(self):
        original = runtime_source.runtime_objects
        def changed(root, commit):
            data = original(root, commit)
            return dict(data, crates='changed') if commit == 'HEAD' else data
        with patch.object(runtime_source, 'runtime_objects', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current'):
                publication.verify()

    def test_boolean_schema_is_rejected(self):
        self.reject(lambda r: r.update(schema=True), 'identity')

    def test_missing_isolation_is_rejected(self):
        self.reject(lambda r: r.update(namespace=r['outer_namespace']), 'isolation')

    def test_complete_dns_data_is_not_an_http_completion(self):
        self.reject(lambda r: r['queries'][1].update(rcode=0, answers=['192.0.2.46']), 'admission')

    def test_failure_warm_read_cannot_send_another_post(self):
        self.reject(lambda r: r['queries'][2].update(peer_delta=1), 'upstream work')

    def test_fin_requires_a_witnessed_incomplete_response(self):
        self.reject(lambda r: r['data_witnesses'][0].update(ping_ack=False), 'DATA')

    def test_tls_shutdown_cannot_replace_tcp_fin(self):
        self.reject(lambda r: r['fin_commands'][0].update(tls_close_notify=True), 'TCP-only')

    def test_deadline_expiry_is_not_fin_detection(self):
        self.reject(lambda r: r.update(fin_result_before_deadline=False), 'windows')

    def test_shutdown_must_release_native_work(self):
        self.reject(lambda r: r['shutdown_resources'].update(workers_in_use='1'), 'ownership')
    def test_current_native_report_requires_v7_failure_budget(self):
        run = copy.deepcopy(self.runs['TLSv1_3']['rust-managed'][0])
        run['shutdown_resources'].update(
            version='7', cache_byte_limit='8192', failure_byte_limit='8192',
            failure_reserved_bytes='0', failure_expiry_records='0', failure_fifo_evictions='0',
        )
        validate_run(run, 'rust-managed', 'TLSv1_3', current=True)
        run['shutdown_resources']['version'] = '6'
        with self.assertRaisesRegex(ValueError, 'shutdown ownership'):
            validate_run(run, 'rust-managed', 'TLSv1_3', current=True)

    def test_unknown_dnssec_bit_cannot_be_a_measured_zero(self):
        self.reject(lambda r: r['peer_requests'][0].update(dnssec_ok=None), 'peer request')

    def test_missing_ede_becomes_a_compatibility_finding(self):
        runs = copy.deepcopy(self.runs)
        for run in runs['TLSv1_3']['rust-managed']:
            run['queries'][1].update(ede=[], edns_options=[])
        result = compare(runs)
        self.assertEqual({row['field'] for row in result['reply_differences']}, {'ede', 'edns_options'})
        self.assertTrue(all(row['disposition'] == 'open compatibility finding'
                            for row in result['reply_differences']))

    def test_replacing_frozen_reference_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            cohort = Path(temporary) / 'cohort'
            shutil.copytree(publication.COHORT, cohort)
            (cohort / 'reference.json').write_text('{}\n')
            with patch.object(publication, 'COHORT', cohort):
                with self.assertRaisesRegex(ValueError, 'publication digest differs'):
                    publication.verify(current=False)


if __name__ == '__main__':
    unittest.main()
