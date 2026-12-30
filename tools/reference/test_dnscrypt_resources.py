"""Reject missing ownership and synthetic changes to the DNSCrypt lifecycle."""

import copy
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import verify_dnscrypt_resources as verifier
from verify_dnscrypt_resources import CASE, PHASES, verify_observation, verify_pair


def observation():
    samples = []
    for (phase, active, certs, keys, nonces), shared in zip(PHASES, (0, 204, 64, 0, 204, 204, 0)):
        row = dict(phase=phase, dnscrypt=dict(
            version=2, active_replies=active, certificate_entries=certs,
            certificate_entry_payload_bytes=128 * certs,
            shared_key_entries=keys, shared_key_capacity=512, shared_key_payload_bytes=shared,
            replay_nonce_entries=nonces, replay_nonce_capacity=8192,
            replay_nonce_payload_bytes=156 * nonces, dnscrypt_socket_owners=0))
        if phase != 'shutdown':
            row['listener_sockets'] = dict(tcp=1, udp=1)
        samples.append(row)
    # These are invented unit-test values, not captured measurements.
    return dict(schema=1, case=CASE, daemon_pid=10, observer_pid=11,
                network_namespace='net:[1234]', pointer_bytes=8,
                daemon_sha256='1' * 64, observer_sha256='2' * 64,
                peer_requests=2, client_replies=2, listeners_rebound_after_shutdown=True,
                samples=samples)


class DNSCryptResourceTests(unittest.TestCase):
    def test_synthetic_independent_pair(self):
        first = observation()
        second = dict(copy.deepcopy(first), daemon_pid=12, observer_pid=13, network_namespace='net:[1235]')
        self.assertEqual(verify_pair([first, second])['lifecycle_samples'], 14)

    def test_unavailable_or_missing_payload_never_means_zero(self):
        for field in ('certificate_entry_payload_bytes', 'shared_key_payload_bytes', 'replay_nonce_payload_bytes'):
            for value in (None, 'unavailable', False, -1):
                record = observation()
                record['samples'][1]['dnscrypt'][field] = value
                with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, 'missing, unavailable or nonnumeric'):
                    verify_observation(record)
            record = observation()
            del record['samples'][1]['dnscrypt'][field]
            with self.subTest(field=field, missing=True), self.assertRaisesRegex(ValueError, 'missing, unavailable or nonnumeric'):
                verify_observation(record)

    def test_held_reply_must_retain_evicted_cipher_payload(self):
        record = observation()
        record['samples'][2]['dnscrypt']['shared_key_payload_bytes'] = 0
        with self.assertRaisesRegex(ValueError, 'evicted reply payload'):
            verify_observation(record)

    def test_cached_index_payload_must_be_accounted_separately(self):
        record = observation()
        record['samples'][2]['dnscrypt']['shared_key_payload_bytes'] += 1
        with self.assertRaisesRegex(ValueError, 'cache-index accounting'):
            verify_observation(record)

    def test_certificate_and_nonce_residency_follow_lifetime(self):
        for index, field in ((2, 'certificate_entry_payload_bytes'), (4, 'replay_nonce_payload_bytes')):
            record = observation()
            record['samples'][index]['dnscrypt'][field] += 1
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'payload'):
                verify_observation(record)

    def test_component_zero_does_not_replace_listener_socket_attribution(self):
        for change in (None, dict(tcp=0, udp=1), dict(tcp=True, udp=1), dict(tcp=1)):
            record = observation()
            record['samples'][0]['listener_sockets'] = change
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'socket attribution'):
                verify_observation(record)

    def test_reply_completion_and_shutdown_cannot_retain_payload(self):
        for index in (3, 6):
            record = observation()
            record['samples'][index]['dnscrypt']['shared_key_payload_bytes'] = 64
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, 'payload lifetime'):
                verify_observation(record)

    def test_lifecycle_cannot_be_truncated_or_reordered(self):
        record = observation()
        record['samples'].pop()
        with self.assertRaisesRegex(ValueError, 'lifecycle is incomplete'):
            verify_observation(record)
        record = observation()
        record['samples'].reverse()
        with self.assertRaisesRegex(ValueError, 'lifecycle order'):
            verify_observation(record)

    def test_process_or_namespace_reuse_is_rejected(self):
        first = observation()
        for changes, message in ((dict(network_namespace='net:[1235]'), 'process identity reused'),
                                 (dict(daemon_pid=12, observer_pid=13), 'namespace reused')):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, message):
                verify_pair([first, dict(copy.deepcopy(first), **changes)])

    def test_independent_observations_must_match(self):
        first = observation()
        second = dict(copy.deepcopy(first), daemon_pid=12, observer_pid=13, network_namespace='net:[1235]')
        second['observer_sha256'] = '3' * 64
        with self.assertRaisesRegex(ValueError, 'independent observations differ'):
            verify_pair([first, second])

    def test_peer_and_shutdown_observations_are_mandatory(self):
        for field, value in (('peer_requests', 3), ('client_replies', True), ('listeners_rebound_after_shutdown', False)):
            record = observation()
            record[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'wire or listener release'):
                verify_observation(record)

    def test_recorded_pairs_remain_verifiable_in_their_source_scope(self):
        for folder in (verifier.FOLDER, verifier.FOLDER.parent / 'dnscrypt-ownership-v2',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-7a893706',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-f743a539',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-f61434e2',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-83de0832',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-ea0c373b',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-6dff0228',
                       verifier.FOLDER.parent / 'dnscrypt-ownership-b142287c'):
            with self.subTest(folder=folder.name):
                self.assertEqual(verifier.verify(folder, require_current=False)['daemon_processes'], 2)

    def test_current_runtime_guard_is_not_downgraded(self):
        with patch.object(verifier, 'qualify_runtime_source', side_effect=ValueError('runtime changed')) as qualify:
            with self.assertRaisesRegex(ValueError, 'runtime changed'):
                verifier.verify()
        self.assertIs(qualify.call_args.kwargs['require_current'], True)

    def test_damaged_artifact_cannot_match_the_frozen_manifest(self):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            for name in ('manifest.json', 'build.json', *verifier.REPORTS):
                shutil.copyfile(verifier.FOLDER / name, folder / name)
            path = folder / verifier.REPORTS[0]
            path.write_bytes(path.read_bytes() + b' ')
            with self.assertRaisesRegex(ValueError, 'recorded artifact differs'):
                verifier.verify(folder)
            manifest = json.loads((folder / 'manifest.json').read_bytes())
            manifest['files'][path.name] = verifier.sha(path.read_bytes())
            (folder / 'manifest.json').write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, 'frozen manifest differs'):
                verifier.verify(folder)


if __name__ == '__main__':
    unittest.main()
