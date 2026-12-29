"""The MI-003 observer must reject altered client, work and ownership evidence."""

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from compare_doh_reuse import ROOT, compare, load_original, verify

DIRECTORY = ROOT / 'evidence/s05/doh-reuse-original-comparison'


def observations():
    return {mode: [json.loads((DIRECTORY / f'{mode}-{repeat}.json').read_text()) for repeat in (1, 2)]
            for mode in ('original', 'rust-default', 'rust-reuse')}


class DohReuseComparison(unittest.TestCase):
    def test_retained_observations(self):
        result = verify(DIRECTORY, current=False)
        self.assertEqual(result['client_replies'], 48)
        self.assertEqual(result['successful_tls_connections_per_run'],
                         {'original': 1, 'rust_default': 4, 'rust_reuse': 2})

    def test_reference_bytes_are_independently_pinned(self):
        original = DIRECTORY / 'original-1.json'
        expected = hashlib.sha256(original.read_bytes()).hexdigest()
        self.assertEqual(load_original(original, expected)['mode'], 'original')
        with tempfile.TemporaryDirectory() as folder:
            changed = Path(folder) / 'changed.json'
            changed.write_bytes(original.read_bytes() + b' ')
            with self.assertRaisesRegex(ValueError, 'original observation digest differs'):
                load_original(changed, expected)

    def test_semantic_rejection_controls(self):
        original = observations()
        controls = [
            ('TLS count', 'original', ['tls_connections'], 2),
            ('original cross-view mapping', 'original', ['peer_requests', 2, 'connection'], 2),
            ('default mapping', 'rust-default', ['peer_requests', 1, 'connection'], 1),
            ('reuse crossed view', 'rust-reuse', ['peer_requests', 2, 'connection'], 1),
            ('warm work', 'rust-reuse', ['queries', 4, 'peer_delta'], 1),
            ('cold silence', 'original', ['queries', 0, 'peer_delta'], 0),
            ('missing peer', 'rust-default', ['peer_requests'], []),
            ('missing handshake', 'original', ['handshakes'], []),
            ('reference dependency drift', 'original', ['reference_files_sha256', 'TechnitiumLibrary'], '0' * 64),
            ('wrong answer', 'rust-reuse', ['queries', 0, 'answers'], ['192.0.2.46']),
            ('wrong owner', 'original', ['queries', 0, 'answer_owners'], ['other.example.']),
            ('changed flags', 'rust-default', ['queries', 0, 'flags'], 0x81a0),
            ('raised TTL', 'rust-reuse', ['queries', 0, 'ttl'], [61]),
            ('expired warm TTL', 'original', ['queries', 4, 'ttl'], [54]),
            ('client view', 'rust-reuse', ['queries', 2, 'source'], '127.0.0.1'),
            ('EDE invented', 'original', ['queries', 0, 'ede'], [{'code': 23, 'text': 'changed'}]),
            ('HTTP path', 'rust-reuse', ['peer_requests', 0, 'path'], '/other'),
            ('DNS flags', 'original', ['peer_requests', 0, 'dnssec_ok'], True),
            ('partial body', 'rust-default', ['peer_requests', 0, 'body_bytes'], 1),
            ('retained owner', 'rust-reuse', ['live_tls_after_shutdown'], 1),
            ('artifact drift', 'rust-default', ['daemon_sha256'], '0' * 64),
        ]
        for label, mode, path, value in controls:
            with self.subTest(control=label):
                altered = copy.deepcopy(original)
                target = altered[mode][0]
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                with self.assertRaises(ValueError):
                    compare(altered['original'], altered['rust-default'], altered['rust-reuse'])

    def test_repeated_process_and_host_namespace_are_rejected(self):
        runs = observations()
        runs['rust-reuse'][0]['process'] = runs['original'][0]['process']
        with self.assertRaisesRegex(ValueError, 'process identity reused'):
            compare(runs['original'], runs['rust-default'], runs['rust-reuse'])
        runs = observations()
        runs['original'][0]['namespace'] = runs['original'][0]['outer_namespace']
        with self.assertRaisesRegex(ValueError, 'isolate the network'):
            compare(runs['original'], runs['rust-default'], runs['rust-reuse'])


if __name__ == '__main__':
    unittest.main()
