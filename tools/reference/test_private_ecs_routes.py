import gzip
import json
from pathlib import Path
import subprocess
import unittest

from s05_cache_builds import (
    CURRENT_CACHE_REPORT,
    CURRENT_AUTHORITY_BUILD,
    CURRENT_SOURCE_COMMIT,
    PRE_CURRENT,
    ROOT,
    check_binding,
)
from runtime_source import same_runtime_source
from verify_private_ecs_routes import validate, verify


FOLDER = Path(__file__).resolve().parents[2] / 'evidence/s05/private-routes'


def record(variant='stock'):
    return json.loads((FOLDER / (variant + '-a.json')).read_bytes())


class PrivateEcsRoutesTests(unittest.TestCase):
    def test_current_source_binding_uses_qualified_daemon_peer_and_cache_observer(self):
        forward = json.loads(CURRENT_AUTHORITY_BUILD.read_bytes())
        cache = json.loads(CURRENT_CACHE_REPORT.read_bytes())['build']
        cases = (
            ('stock', forward['daemon'], None),
            ('observer', cache['observer'], cache['observer']['overlay_sha256']),
        )
        for variant, binary, overlay_sha256 in cases:
            with self.subTest(variant=variant):
                record = dict(
                    source_commit=CURRENT_SOURCE_COMMIT,
                    peer_sha256=forward['peer']['binary_sha256'],
                    daemon_sha256=binary['binary_sha256'],
                    overlay_sha256=overlay_sha256,
                )
                bound_forward, bound_cache = check_binding(record, variant)
                self.assertEqual(bound_forward['peer_commit'], CURRENT_SOURCE_COMMIT)
                self.assertEqual(bound_cache['producer_commit'], cache['producer_commit'])
                record['daemon_sha256'] = '0' * 64
                with self.assertRaisesRegex(ValueError, 'executable or overlay differs'):
                    check_binding(record, variant)

    def test_archived_current_binding_keeps_its_original_build_roles(self):
        raw = (PRE_CURRENT / 'private-routes.json.gz').read_bytes()
        record = json.loads(gzip.decompress(raw))['stock-a']
        forward, cache = check_binding(record, 'stock')
        self.assertEqual(record['source_commit'], forward['peer_commit'])
        self.assertEqual(record['daemon_sha256'], forward['signed']['binary_sha256'])
        self.assertEqual(cache['producer_commit'], 'eca66a1b169ddd06a95428edec28a457f4f1d5d0')

    def test_collector_commit_with_runtime_drift_cannot_borrow_reviewed_builds(self):
        commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        self.assertFalse(same_runtime_source(ROOT, commit, CURRENT_SOURCE_COMMIT))
        forward = json.loads(CURRENT_AUTHORITY_BUILD.read_bytes())
        cache = json.loads(CURRENT_CACHE_REPORT.read_bytes())['build']
        record = dict(
            source_commit=commit,
            peer_sha256=forward['peer']['binary_sha256'],
            daemon_sha256=forward['daemon']['binary_sha256'],
            overlay_sha256=None,
        )
        with self.assertRaisesRegex(ValueError, 'signed cache executable or overlay differs'):
            check_binding(record, 'stock')

    def test_paired_matrix(self):
        self.assertEqual(verify(require_current=False), 92)

    def test_requalified_current_paired_matrix(self):
        if same_runtime_source(ROOT, CURRENT_SOURCE_COMMIT, 'HEAD'):
            self.assertEqual(verify(require_current=True), 92)
        else:
            with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
                verify(require_current=True)

    def test_paired_tcp_matrix(self):
        self.assertEqual(verify(FOLDER.parent / 'private-tcp-routes', require_current=False), 42)

    def test_paired_additional_matrix(self):
        self.assertEqual(verify(FOLDER.parent / 'private-additional-routes', require_current=False), 46)

    def test_tcp_framing_failure(self):
        data = json.loads((FOLDER.parent / 'private-tcp-routes/stock-a.json').read_bytes())
        data['results'][0]['tcp_relay']['errors'].append('truncated frame')
        with self.assertRaisesRegex(ValueError, 'TCP framing or source binding differs'):
            validate(data, 'stock', require_current=False)

    def test_missing_peer_observer(self):
        data = record()
        peer = data['results'][0]['peer'][0]
        peer.pop('ecs', None)
        peer.pop('ecs_request', None)
        with self.assertRaisesRegex(ValueError, 'peer observer missing'):
            validate(data, 'stock', require_current=False)

    def test_private_source_disclosure(self):
        data = record()
        data['results'][0]['peer'][0]['ecs'] = True
        with self.assertRaisesRegex(ValueError, 'private source disclosure'):
            validate(data, 'stock', require_current=False)

    def test_silent_public_control(self):
        data = record()
        control = next(row for row in data['results'] if row['recipe'] == 'public-v4-control')
        control['peer'][0]['ecs'] = False
        control['peer'][0]['ecs_request'] = None
        with self.assertRaisesRegex(ValueError, 'public control differs'):
            validate(data, 'stock', require_current=False)

    def test_private_prefix_reply_scope(self):
        data = record()
        row = next(row for row in data['results'] if row['recipe'] == 'private-explicit')
        row['replies'][0]['ecs']['scope'] = 24
        with self.assertRaisesRegex(ValueError, 'client result differs'):
            validate(data, 'stock', require_current=False)

    def test_missing_cache_publication(self):
        data = record('observer')
        data['snapshots'].pop(0)
        with self.assertRaisesRegex(ValueError, 'publication or warm selection missing'):
            validate(data, 'observer', require_current=False)

    def test_wrong_encrypted_route(self):
        data = record()
        row = next(row for row in data['results'] if row['route'] == 'doh-native')
        row['peer'][0]['sni'] = 'another.lab.example.com'
        with self.assertRaisesRegex(ValueError, 'encrypted route differs'):
            validate(data, 'stock', require_current=False)


if __name__ == '__main__':
    unittest.main()
