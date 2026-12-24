import json
from pathlib import Path
import unittest

from verify_private_ecs_routes import validate, verify


FOLDER = Path(__file__).resolve().parents[2] / 'evidence/s05/private-routes'


def record(variant='stock'):
    return json.loads((FOLDER / (variant + '-a.json')).read_bytes())


class PrivateEcsRoutesTests(unittest.TestCase):
    def test_paired_matrix(self):
        self.assertEqual(verify(require_current=False), 92)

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
